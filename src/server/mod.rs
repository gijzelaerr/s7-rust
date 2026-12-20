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

pub mod model;
pub mod session;

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use self::model::{ClientState, Shared, serve};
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
    streams: Mutex<Vec<TcpStream>>,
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
                streams: Mutex::new(Vec::new()),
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
            Some(a) if start + data.len() <= a.data.len() => {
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
        let listener = TcpListener::bind(address)?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        self.inner.running.store(true, Ordering::SeqCst);
        self.shared().cpu = 8;
        let inner = Arc::clone(&self.inner);
        self.listener = Some(thread::spawn(move || accept_loop(&inner, &listener)));
        Ok(port)
    }

    /// Stop listening, close every client connection and set the CPU to STOP.
    pub fn stop(&mut self) {
        self.inner.running.store(false, Ordering::SeqCst);
        if let Some(h) = self.listener.take() {
            let _ = h.join();
        }
        for s in self
            .inner
            .streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            let _ = s.shutdown(Shutdown::Both);
        }
        self.shared().cpu = 4;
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
    while inner.running.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_nodelay(true);
                if let Ok(clone) = stream.try_clone() {
                    inner
                        .streams
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(clone);
                }
                let inner = Arc::clone(inner);
                workers.push(thread::spawn(move || {
                    inner.clients.fetch_add(1, Ordering::SeqCst);
                    let _ = handle_client(&inner, stream);
                    inner.clients.fetch_sub(1, Ordering::SeqCst);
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

fn handle_client(inner: &Inner, mut stream: TcpStream) -> io::Result<()> {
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
        let frames = {
            let mut shared = inner.shared.lock().unwrap_or_else(|e| e.into_inner());
            serve(&PlcDateTime::now_utc(), &mut shared, &mut client, &pdu)
        };
        for f in frames {
            match send(&f) {
                Some(b) => stream.write_all(&b)?,
                None => return Ok(()),
            }
        }
    }
}
