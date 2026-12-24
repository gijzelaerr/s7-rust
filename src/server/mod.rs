//! An S7 server emulator, python-snap7's `snap7.server.Server`: it answers setup
//! communication, read and write var (one item or several), USER_DATA (block lists and info,
//! SZL, clock, password), PLC control, upload and download jobs from registered memory areas.
//!
//! [`model`] and [`session`] are the s7-lean model of python-snap7's server without I/O;
//! [`Server`] runs them for TCP clients, one thread per client. The areas and the CPU state
//! are shared by every client; an upload or download belongs to the client that started it.
//! The clock it reports is this machine's clock in UTC.
//!
//! ```no_run
//! use s7::Area;
//! use s7::server::Server;
//!
//! let mut server = Server::new();
//! server.register_area(Area::DataBlocks, 1, vec![0; 100]);
//! let port = server.start("127.0.0.1:0").unwrap();
//! // ... connect clients to `port`
//! server.stop();
//! ```

mod events;
pub mod model;
pub mod session;

pub use self::events::{
    DEFAULT_MAX_CLIENTS, EVC_CLIENT_ADDED, EVC_CLIENT_DISCONNECTED, EVC_CLIENT_EXCEPTION,
    EVC_CLIENT_NO_ROOM, EVC_DATA_READ, EVC_DATA_WRITE, EVC_LISTENER_CANNOT_START,
    EVC_SERVER_STARTED, EVC_SERVER_STOPPED, SRV_AREA_CT, SRV_AREA_DB, SRV_AREA_MK, SRV_AREA_PA,
    SRV_AREA_PE, SRV_AREA_TM,
};
pub use self::events::{Event, MaskKind, event_text};
pub use self::model::Access;

use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use self::events::{Callbacks, EventLog, RwCallback, data_event};
use self::model::{ClientState, ItemHooks, Shared, item_areas, serve_with};
use self::session::{MAX_REASSEMBLED, cc_bytes, dc_bytes, parse_cr, send};
use crate::s7::Area;
use crate::userdata::PlcDateTime;

/// The CPU state the server reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuStatus {
    Unknown,
    Stop,
    Run,
}

impl CpuStatus {
    fn code(self) -> u8 {
        match self {
            CpuStatus::Unknown => 0,
            CpuStatus::Stop => 4,
            CpuStatus::Run => 8,
        }
    }

    fn of(code: u8) -> CpuStatus {
        match code {
            8 => CpuStatus::Run,
            4 => CpuStatus::Stop,
            _ => CpuStatus::Unknown,
        }
    }
}

struct Inner {
    shared: Mutex<Shared>,
    running: AtomicBool,
    clients: AtomicUsize,
    max_clients: AtomicUsize,
    /// A handle to every connected client, by an id of its own, for `stop` to close.
    streams: Mutex<HashMap<u64, TcpStream>>,
    log: Mutex<EventLog>,
    callbacks: Mutex<Callbacks>,
    locked: Mutex<HashSet<(u8, u32)>>,
    area_free: Condvar,
    rw: Mutex<Option<RwCallback>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Inner {
    /// Queue an event (if it passes the log mask) and give it to the callbacks, one event at a time.
    fn emit(&self, e: &Event) {
        let mut callbacks = lock(&self.callbacks);
        let to_callback = {
            let mut log = lock(&self.log);
            log.push(e);
            e.code & log.event_mask != 0
        };
        if e.code == EVC_DATA_READ
            && let Some(f) = callbacks.on_read.as_mut()
        {
            f(e);
        }
        if to_callback && let Some(f) = callbacks.on_event.as_mut() {
            f(e);
        }
    }

    fn emit_code(&self, code: u32, sender: u32) {
        self.emit(&Event::new(code, sender));
    }
}

/// The item hooks for one client's PDU: the read/write area callback, if any, and the data events.
struct ClientHooks<'a> {
    sender: u32,
    rw: Option<&'a mut RwCallback>,
    pending: Vec<Event>,
}

impl ItemHooks for ClientHooks<'_> {
    fn serves_items(&self) -> bool {
        self.rw.is_some()
    }

    fn rw(&mut self, access: &Access, data: &mut [u8]) -> bool {
        match self.rw.as_mut() {
            Some(f) => f(self.sender, access, data),
            None => false,
        }
    }

    fn after(&mut self, access: &Access) {
        if access.result == 0xff {
            self.pending.push(data_event(self.sender, access));
        }
    }
}

fn sender_of(address: Option<SocketAddr>) -> u32 {
    match address.map(|a| a.ip()) {
        Some(IpAddr::V4(ip)) => u32::from(ip),
        _ => 0,
    }
}

/// The S7 server emulator.
pub struct Server {
    inner: Arc<Inner>,
    listener: Option<JoinHandle<()>>,
}

impl Default for Server {
    fn default() -> Self {
        Server::new()
    }
}

impl Server {
    /// A stopped server with no areas.
    pub fn new() -> Server {
        Server {
            inner: Arc::new(Inner {
                shared: Mutex::new(Shared {
                    cpu: 4,
                    areas: Vec::new(),
                }),
                running: AtomicBool::new(false),
                clients: AtomicUsize::new(0),
                max_clients: AtomicUsize::new(DEFAULT_MAX_CLIENTS),
                streams: Mutex::new(HashMap::new()),
                log: Mutex::new(EventLog::default()),
                callbacks: Mutex::new(Callbacks::default()),
                locked: Mutex::new(HashSet::new()),
                area_free: Condvar::new(),
                rw: Mutex::new(None),
            }),
            listener: None,
        }
    }

    fn shared(&self) -> MutexGuard<'_, Shared> {
        self.inner.shared.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn register(&self, area: Area, index: u32, data: Vec<u8>, read_only: bool) {
        let mut s = self.shared();
        let code = area.code();
        s.areas.retain(|a| !(a.code == code && a.index == index));
        s.areas.push(self::model::Area {
            code,
            index,
            data,
            read_only,
        });
    }

    /// Register (or replace) a memory area: a DB number for data blocks, else 0.
    pub fn register_area(&self, area: Area, index: u32, data: Vec<u8>) {
        self.register(area, index, data, false);
    }

    /// Register an area whose client writes are refused.
    pub fn register_read_only_area(&self, area: Area, index: u32, data: Vec<u8>) {
        self.register(area, index, data, true);
    }

    /// Remove an area; `false` when it was not registered.
    pub fn unregister_area(&self, area: Area, index: u32) -> bool {
        let mut s = self.shared();
        let code = area.code();
        let before = s.areas.len();
        s.areas.retain(|a| !(a.code == code && a.index == index));
        s.areas.len() != before
    }

    /// A copy of an area's bytes.
    pub fn area(&self, area: Area, index: u32) -> Option<Vec<u8>> {
        let code = area.code();
        self.shared()
            .areas
            .iter()
            .find(|a| a.code == code && a.index == index)
            .map(|a| a.data.clone())
    }

    /// Change an area's bytes from the server side; `false` when it is not registered or
    /// the range is outside it.
    pub fn write_area(&self, area: Area, index: u32, start: usize, data: &[u8]) -> bool {
        let code = area.code();
        let mut s = self.shared();
        match s
            .areas
            .iter_mut()
            .find(|a| a.code == code && a.index == index)
        {
            Some(a) if start <= a.data.len() && data.len() <= a.data.len() - start => {
                a.data[start..start + data.len()].copy_from_slice(data);
                true
            }
            _ => false,
        }
    }

    /// The CPU state the server reports.
    pub fn cpu_status(&self) -> CpuStatus {
        CpuStatus::of(self.shared().cpu)
    }

    /// Set the CPU state the server reports.
    pub fn set_cpu_status(&self, status: CpuStatus) {
        self.shared().cpu = status.code();
    }

    /// The number of connected clients.
    pub fn client_count(&self) -> usize {
        self.inner.clients.load(Ordering::SeqCst)
    }

    /// Whether the server is listening.
    pub fn is_running(&self) -> bool {
        self.inner.running.load(Ordering::SeqCst)
    }

    /// Listen on `address` (`"0.0.0.0:102"`, or port 0 for any free port) and set the CPU to
    /// RUN. Returns the port listened on.
    pub fn start(&mut self, address: &str) -> io::Result<u16> {
        if self.is_running() {
            return Err(io::Error::other("server is already running"));
        }
        let bound = TcpListener::bind(address).and_then(|l| {
            l.set_nonblocking(true)?;
            let port = l.local_addr()?.port();
            Ok((l, port))
        });
        let (listener, port) = match bound {
            Ok(b) => b,
            Err(e) => {
                self.inner.emit_code(EVC_LISTENER_CANNOT_START, 0);
                return Err(e);
            }
        };
        self.inner.running.store(true, Ordering::SeqCst);
        self.shared().cpu = 8;
        self.inner.emit_code(EVC_SERVER_STARTED, 0);
        let inner = Arc::clone(&self.inner);
        self.listener = Some(thread::spawn(move || accept_loop(&inner, &listener)));
        Ok(port)
    }

    /// Stop listening, close every client connection and set the CPU to STOP.
    pub fn stop(&mut self) {
        let was_running = self.inner.running.swap(false, Ordering::SeqCst);
        for s in lock(&self.inner.streams).values() {
            let _ = s.shutdown(Shutdown::Both);
        }
        // Wake the clients waiting for a locked area; with the lock held, so that none is between
        // its check of `running` and its wait.
        drop(lock(&self.inner.locked));
        self.inner.area_free.notify_all();
        if let Some(h) = self.listener.take() {
            let _ = h.join();
        }
        self.shared().cpu = 4;
        if was_running {
            self.inner.emit_code(EVC_SERVER_STOPPED, 0);
        }
    }

    /// Set the function every event that passes the event mask is given to
    /// (`Srv_SetEventsCallback`). It runs on a server thread, one event at a time, and may call
    /// the server's other methods but not set or clear a callback. Once this returns, the
    /// callback it replaced is not running.
    pub fn set_events_callback(&self, callback: impl FnMut(&Event) + Send + 'static) {
        lock(&self.inner.callbacks).on_event = Some(Box::new(callback));
    }

    /// Remove the events callback.
    pub fn clear_events_callback(&self) {
        lock(&self.inner.callbacks).on_event = None;
    }

    /// Set the function every data read event is given to, whatever the masks
    /// (`Srv_SetReadEventsCallback`).
    pub fn set_read_events_callback(&self, callback: impl FnMut(&Event) + Send + 'static) {
        lock(&self.inner.callbacks).on_read = Some(Box::new(callback));
    }

    /// Remove the read events callback.
    pub fn clear_read_events_callback(&self) {
        lock(&self.inner.callbacks).on_read = None;
    }

    /// Take the oldest event of the queue (`Srv_PickEvent`). The queue keeps the last 1024
    /// events that passed the log mask.
    pub fn pick_event(&self) -> Option<Event> {
        lock(&self.inner.log).queue.pop_front()
    }

    /// Empty the event queue (`Srv_ClearEvents`).
    pub fn clear_events(&self) {
        lock(&self.inner.log).queue.clear();
    }

    /// The event mask (it filters the events callback) or the log mask (it filters the
    /// queue); both start as 0xFFFFFFFF. An event passes when its code and the mask share a bit.
    pub fn mask(&self, kind: MaskKind) -> u32 {
        let log = lock(&self.inner.log);
        match kind {
            MaskKind::Event => log.event_mask,
            MaskKind::Log => log.log_mask,
        }
    }

    /// Set the event mask or the log mask (`Srv_SetMask`).
    pub fn set_mask(&self, kind: MaskKind, mask: u32) {
        let mut log = lock(&self.inner.log);
        match kind {
            MaskKind::Event => log.event_mask = mask,
            MaskKind::Log => log.log_mask = mask,
        }
    }

    /// Hold off client reads and writes of a registered area until [`Server::unlock_area`]
    /// (`Srv_LockArea`), for example to change several values with [`Server::write_area`] at
    /// once. It waits while a client request or another thread holds the area. False when the
    /// area is not registered.
    pub fn lock_area(&self, area: Area, index: u32) -> bool {
        let key = (area.code(), index);
        let mut locked = lock(&self.inner.locked);
        while locked.contains(&key) {
            locked = self
                .inner
                .area_free
                .wait(locked)
                .unwrap_or_else(|e| e.into_inner());
        }
        if self.area(area, index).is_none() {
            return false;
        }
        locked.insert(key);
        true
    }

    /// Release an area [`Server::lock_area`] locked (`Srv_UnlockArea`); false when it was not locked.
    pub fn unlock_area(&self, area: Area, index: u32) -> bool {
        let released = lock(&self.inner.locked).remove(&(area.code(), index));
        if released {
            self.inner.area_free.notify_all();
        }
        released
    }

    /// Serve every read and write item with `callback` instead of the registered areas
    /// (`Srv_SetRWAreaCallback`): it gets the client's IPv4 address as a number, the item, and
    /// the item's bytes: a read fills them (for a BIT item, the whole byte at `start`; the
    /// server takes the bit), a write gets them (for a BIT item, one byte holding 0 or 1). It
    /// returns true when it served the item, false to answer "object does not exist". It runs
    /// on a server thread, one call at a time, and may call the server's other methods but not
    /// set or clear this callback. Area locks do not apply while it is set.
    pub fn set_rw_area_callback(
        &self,
        callback: impl FnMut(u32, &Access, &mut [u8]) -> bool + Send + 'static,
    ) {
        *lock(&self.inner.rw) = Some(Box::new(callback));
    }

    /// Go back to serving items from the registered areas.
    pub fn clear_rw_area_callback(&self) {
        *lock(&self.inner.rw) = None;
    }

    /// The number of clients served at once; one more is refused with an
    /// [`EVC_CLIENT_NO_ROOM`] event. Starts as [`DEFAULT_MAX_CLIENTS`]. False (and no change)
    /// for 0.
    pub fn set_max_clients(&self, n: usize) -> bool {
        if n == 0 {
            return false;
        }
        self.inner.max_clients.store(n, Ordering::SeqCst);
        true
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if self.is_running() {
            self.stop();
        }
    }
}

fn accept_loop(inner: &Arc<Inner>, listener: &TcpListener) {
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    let mut next_id = 0u64;
    while inner.running.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, peer)) => {
                let sender = sender_of(Some(peer));
                if inner.clients.load(Ordering::SeqCst) >= inner.max_clients.load(Ordering::SeqCst)
                {
                    inner.emit_code(EVC_CLIENT_NO_ROOM, sender);
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                inner.clients.fetch_add(1, Ordering::SeqCst);
                inner.emit_code(EVC_CLIENT_ADDED, sender);
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_nodelay(true);
                if let Ok(clone) = stream.try_clone() {
                    lock(&inner.streams).insert(next_id, clone);
                }
                let id = next_id;
                next_id += 1;
                let inner = Arc::clone(inner);
                workers.push(thread::spawn(move || {
                    if handle_client(&inner, stream, sender).is_err() {
                        inner.emit_code(EVC_CLIENT_EXCEPTION, sender);
                    }
                    // the last handle to the socket: dropping it closes the connection
                    lock(&inner.streams).remove(&id);
                    inner.clients.fetch_sub(1, Ordering::SeqCst);
                    inner.emit_code(EVC_CLIENT_DISCONNECTED, sender);
                }));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => thread::sleep(Duration::from_millis(20)),
        }
        workers.retain(|w| !w.is_finished());
    }
    for w in workers {
        let _ = w.join();
    }
}

/// One TPKT payload; `None` at the end of the stream or for a frame the server refuses.
fn read_tpkt(stream: &mut TcpStream, inner: &Inner) -> Option<Vec<u8>> {
    let mut header = [0u8; 4];
    read_exact(stream, &mut header, inner)?;
    let n = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if header[0] != 3 || n < 4 {
        return None;
    }
    let mut payload = vec![0u8; n - 4];
    read_exact(stream, &mut payload, inner)?;
    Some(payload)
}

fn read_exact(stream: &mut TcpStream, buf: &mut [u8], inner: &Inner) -> Option<()> {
    let mut got = 0;
    while got < buf.len() {
        match stream.read(&mut buf[got..]) {
            Ok(0) => return None,
            Ok(k) => got += k,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                if !inner.running.load(Ordering::SeqCst) {
                    return None;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    Some(())
}

fn handle_client(inner: &Inner, mut stream: TcpStream, sender: u32) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_millis(200)))?;
    let Some(cr) = read_tpkt(&mut stream, inner) else {
        return Ok(());
    };
    let Some(iso) = parse_cr(&cr) else {
        return Ok(());
    };
    let Some(cc) = cc_bytes(&iso) else {
        return Ok(());
    };
    stream.write_all(&cc)?;
    let mut client = ClientState::default();
    loop {
        let mut pdu = Vec::new();
        loop {
            let Some(frame) = read_tpkt(&mut stream, inner) else {
                return Ok(());
            };
            let [_, t, eot, fragment @ ..] = frame.as_slice() else {
                return Ok(());
            };
            if *t == 0x80 {
                stream.write_all(&dc_bytes(&iso))?;
                return Ok(());
            }
            if *t != 0xf0 || pdu.len() + fragment.len() > MAX_REASSEMBLED {
                return Ok(());
            }
            pdu.extend_from_slice(fragment);
            if eot & 0x80 != 0 {
                break;
            }
        }
        let Some((frames, pending)) = serve_pdu(inner, &mut client, &pdu, sender) else {
            return Ok(());
        };
        for e in &pending {
            inner.emit(e);
        }
        for f in frames {
            match send(&f) {
                Some(b) => stream.write_all(&b)?,
                None => return Ok(()),
            }
        }
    }
}

/// Serve one PDU: with the read/write area callback when one is set and the PDU is a read or
/// write job, else from the areas once no item's area is locked. Returns the frames to send and
/// the data events; `None` when the server stops while an area is locked.
fn serve_pdu(
    inner: &Inner,
    client: &mut ClientState,
    pdu: &[u8],
    sender: u32,
) -> Option<(Vec<Vec<u8>>, Vec<Event>)> {
    let now = PlcDateTime::now_utc();
    let areas = item_areas(pdu);
    if !areas.is_empty() {
        let mut rw = lock(&inner.rw);
        if let Some(f) = rw.as_mut() {
            let mut hooks = ClientHooks {
                sender,
                rw: Some(f),
                pending: Vec::new(),
            };
            let frames = serve_with(&now, &mut Shared::default(), client, pdu, &mut hooks);
            return Some((frames, hooks.pending));
        }
    }
    let mut locked = lock(&inner.locked);
    while areas.iter().any(|k| locked.contains(k)) {
        if !inner.running.load(Ordering::SeqCst) {
            return None;
        }
        locked = inner
            .area_free
            .wait(locked)
            .unwrap_or_else(|e| e.into_inner());
    }
    let mut hooks = ClientHooks {
        sender,
        rw: None,
        pending: Vec::new(),
    };
    let frames = serve_with(&now, &mut lock(&inner.shared), client, pdu, &mut hooks);
    drop(locked);
    Some((frames, hooks.pending))
}
