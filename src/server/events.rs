//! Server events (native Snap7's `TSrvEvent`), the event queue and the masks.

use std::collections::VecDeque;
use std::time::SystemTime;

use super::model::Access;

/// Event codes, as python-snap7's server reports them (native Snap7's `evc*` values).
pub const EVC_SERVER_STARTED: u32 = 0x0000_0001;
pub const EVC_SERVER_STOPPED: u32 = 0x0000_0002;
pub const EVC_LISTENER_CANNOT_START: u32 = 0x0000_0004;
pub const EVC_CLIENT_ADDED: u32 = 0x0000_0008;
pub const EVC_CLIENT_NO_ROOM: u32 = 0x0000_0020;
pub const EVC_CLIENT_EXCEPTION: u32 = 0x0000_0040;
pub const EVC_CLIENT_DISCONNECTED: u32 = 0x0000_0080;
pub const EVC_DATA_READ: u32 = 0x0002_0000;
pub const EVC_DATA_WRITE: u32 = 0x0004_0000;

/// python-snap7's `SrvArea` codes, which data events carry in `param1`. They differ from the
/// wire area codes.
pub const SRV_AREA_PE: u16 = 0;
pub const SRV_AREA_PA: u16 = 1;
pub const SRV_AREA_MK: u16 = 2;
pub const SRV_AREA_CT: u16 = 3;
pub const SRV_AREA_TM: u16 = 4;
pub const SRV_AREA_DB: u16 = 5;

/// The client limit a new server starts with, python-snap7's default.
pub const DEFAULT_MAX_CLIENTS: usize = 64;

const QUEUE_CAPACITY: usize = 1024;

/// Which mask (`Srv_GetMask`, `Srv_SetMask`): the event mask filters the events callback, the
/// log mask the event queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MaskKind {
    Event,
    Log,
}

/// One server event (Snap7's `TSrvEvent`). `sender` is the client's IPv4 address as a number
/// (0 for the server's own events). A data event ([`EVC_DATA_READ`], [`EVC_DATA_WRITE`]: an
/// item a client read or wrote successfully) has `param1` the `SrvArea` code, `param2` the DB
/// number, `param3` the first byte and `param4` the size in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Event {
    pub time: SystemTime,
    pub sender: u32,
    pub code: u32,
    pub ret_code: u16,
    pub param1: u16,
    pub param2: u16,
    pub param3: u16,
    pub param4: u16,
}

impl Event {
    pub(crate) fn new(code: u32, sender: u32) -> Event {
        Event {
            time: SystemTime::now(),
            sender,
            code,
            ret_code: 0,
            param1: 0,
            param2: 0,
            param3: 0,
            param4: 0,
        }
    }

    /// python-snap7's text for the event (`Srv_EventText`).
    pub fn text(&self) -> String {
        event_text(self.code)
    }
}

/// python-snap7's text for an event code (`Srv_EventText`).
pub fn event_text(code: u32) -> String {
    match code {
        EVC_SERVER_STARTED => "Server started".into(),
        EVC_SERVER_STOPPED => "Server stopped".into(),
        EVC_LISTENER_CANNOT_START => "Listener cannot start".into(),
        EVC_CLIENT_ADDED => "Client connected".into(),
        EVC_CLIENT_NO_ROOM => "Client rejected: no room".into(),
        EVC_CLIENT_EXCEPTION => "Client exception".into(),
        EVC_CLIENT_DISCONNECTED => "Client disconnected".into(),
        EVC_DATA_READ => "Read operation completed".into(),
        EVC_DATA_WRITE => "Write operation completed".into(),
        _ => format!("Event code: 0x{code:06x}"),
    }
}

fn srv_area(code: u8) -> u16 {
    match code {
        0x81 => SRV_AREA_PE,
        0x82 => SRV_AREA_PA,
        0x83 => SRV_AREA_MK,
        0x1c => SRV_AREA_CT,
        0x1d => SRV_AREA_TM,
        _ => SRV_AREA_DB,
    }
}

pub(crate) fn data_event(sender: u32, a: &Access) -> Event {
    Event {
        param1: srv_area(a.area),
        param2: a.index as u16,
        param3: a.start as u16,
        param4: a.size as u16,
        ..Event::new(
            if a.write {
                EVC_DATA_WRITE
            } else {
                EVC_DATA_READ
            },
            sender,
        )
    }
}

pub(crate) struct EventLog {
    pub queue: VecDeque<Event>,
    pub event_mask: u32,
    pub log_mask: u32,
}

impl Default for EventLog {
    fn default() -> Self {
        EventLog {
            queue: VecDeque::new(),
            event_mask: 0xFFFF_FFFF,
            log_mask: 0xFFFF_FFFF,
        }
    }
}

impl EventLog {
    pub fn push(&mut self, e: &Event) {
        if e.code & self.log_mask == 0 {
            return;
        }
        if self.queue.len() == QUEUE_CAPACITY {
            self.queue.pop_front();
        }
        self.queue.push_back(*e);
    }
}

pub(crate) type EventCallback = Box<dyn FnMut(&Event) + Send>;
pub(crate) type RwCallback = Box<dyn FnMut(u32, &Access, &mut [u8]) -> bool + Send>;

#[derive(Default)]
pub(crate) struct Callbacks {
    pub on_event: Option<EventCallback>,
    pub on_read: Option<EventCallback>,
}
