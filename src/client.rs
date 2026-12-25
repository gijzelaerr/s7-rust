//! A blocking classic S7 client with python-snap7's operations.

use std::net::ToSocketAddrs;
use std::thread;
use std::time::{Duration, Instant};

use crate::blocks::{self, BlockCounts, BlockInfo, BlockType};
use crate::error::Error;
use crate::routing::Target;
use crate::s7::{self, Area, MemoryRange, ReadItemResult, WriteItemResult};
use crate::szl;
use crate::transport::{IsoConnection, IsoSettings, Tsap};
use crate::userdata::{self, CpuState, PlcDateTime, Szl, UserDataResponse};

/// Connection parameters.
///
/// ```no_run
/// use std::time::Duration;
/// use s7::{Client, ConnectOptions};
///
/// let options = ConnectOptions::new().receive_timeout(Duration::from_secs(2)).auto_reconnect(true);
/// let client = Client::connect_with("192.168.0.10", 0, 1, options)?;
/// # Ok::<(), s7::Error>(())
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ConnectOptions {
    /// TCP port (102).
    pub port: u16,
    /// Local TSAP (0x0100).
    pub local_tsap: u16,
    /// Remote TSAP; `None` derives it from the connection type, rack and slot.
    pub remote_tsap: Option<Tsap>,
    /// Connection type of the derived remote TSAP: 1 = PG, 2 = OP, 3 = S7 basic.
    pub connection_type: u8,
    /// PDU length proposed in setup communication (960); the PLC grants at most its own.
    pub pdu_length: u16,
    /// How many read requests may be on their way at once (8). It is proposed in setup communication and the PLC
    /// grants at most its own number (an S7-1215C and an S7-1512SP: 3). 1 sends one request at a time, as writes
    /// always go.
    pub max_parallel: u16,
    pub connect_timeout: Duration,
    pub receive_timeout: Duration,
    /// Route the connection through the gateway to this target (S7 routing).
    pub route: Option<Target>,
    /// Reconnect after a lost connection and retry the operation (reads only once a request was sent).
    pub auto_reconnect: bool,
    pub max_retries: u32,
    pub retry_delay: Duration,
}

impl ConnectOptions {
    /// The defaults; every setter below changes one of them.
    pub fn new() -> Self {
        Self::default()
    }

    /// The TCP port (102).
    #[must_use]
    pub fn port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// The local TSAP (0x0100).
    #[must_use]
    pub fn local_tsap(mut self, local_tsap: u16) -> Self {
        self.local_tsap = local_tsap;
        self
    }

    /// A remote TSAP instead of the one derived from the connection type, rack and slot.
    #[must_use]
    pub fn remote_tsap(mut self, remote_tsap: Tsap) -> Self {
        self.remote_tsap = Some(remote_tsap);
        self
    }

    /// The connection type of the derived remote TSAP: 1 = PG, 2 = OP, 3 = S7 basic.
    #[must_use]
    pub fn connection_type(mut self, connection_type: u8) -> Self {
        self.connection_type = connection_type;
        self
    }

    /// The PDU length to propose (960).
    #[must_use]
    pub fn pdu_length(mut self, pdu_length: u16) -> Self {
        self.pdu_length = pdu_length;
        self
    }

    /// How many read requests may be on their way at once (8), as far as the PLC grants it.
    #[must_use]
    pub fn max_parallel(mut self, max_parallel: u16) -> Self {
        self.max_parallel = max_parallel;
        self
    }

    /// How long to wait for the TCP connection and its handshake (5 s).
    #[must_use]
    pub fn connect_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self
    }

    /// How long to wait for a reply (5 s).
    #[must_use]
    pub fn receive_timeout(mut self, receive_timeout: Duration) -> Self {
        self.receive_timeout = receive_timeout;
        self
    }

    /// Route the connection through the gateway to this target (S7 routing).
    #[must_use]
    pub fn route(mut self, route: Target) -> Self {
        self.route = Some(route);
        self
    }

    /// Reconnect after a lost connection and retry the operation (reads only once a request was sent).
    #[must_use]
    pub fn auto_reconnect(mut self, auto_reconnect: bool) -> Self {
        self.auto_reconnect = auto_reconnect;
        self
    }

    /// How often a reconnection is tried again (3).
    #[must_use]
    pub fn max_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries;
        self
    }

    /// The wait before the second attempt to reconnect (1 s); it doubles after each attempt.
    #[must_use]
    pub fn retry_delay(mut self, retry_delay: Duration) -> Self {
        self.retry_delay = retry_delay;
        self
    }
}

impl Default for ConnectOptions {
    fn default() -> Self {
        ConnectOptions {
            port: 102,
            local_tsap: 0x0100,
            remote_tsap: None,
            connection_type: 1,
            pdu_length: 960,
            max_parallel: 8,
            connect_timeout: Duration::from_secs(5),
            receive_timeout: Duration::from_secs(5),
            route: None,
            auto_reconnect: false,
            max_retries: 3,
            retry_delay: Duration::from_secs(1),
        }
    }
}

/// The remote TSAP of a CPU: connection type, rack and slot.
pub fn remote_tsap(connection_type: u8, rack: u8, slot: u8) -> u16 {
    (u16::from(connection_type) << 8) | (u16::from(rack) << 5) | u16::from(slot)
}

/// One item of [`Client::read_multi_vars`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadItem {
    pub area: Area,
    pub db_number: u16,
    pub start: usize,
    /// Bytes, or counters/timers for those areas.
    pub count: usize,
}

/// One item of [`Client::write_multi_vars`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteItem {
    pub area: Area,
    pub db_number: u16,
    pub start: usize,
    pub data: Vec<u8>,
}

/// A connected client.
#[derive(Debug)]
pub struct Client {
    host: String,
    options: ConnectOptions,
    remote: Tsap,
    connection: Option<IsoConnection>,
    pdu_length: usize,
    /// How many read requests the PLC takes at once.
    parallel: usize,
    reference: u16,
    exec_time: Duration,
    pub(crate) on_done: Option<crate::asynchronous::AsCallback>,
}

/// The PLC sent something that does not add up.
fn protocol_error(message: impl Into<String>) -> Error {
    Error::Decode(crate::DecodeError::field(0, message))
}

const READ_OVERHEAD: usize = 18;
const WRITE_OVERHEAD: usize = 35;

impl Client {
    /// Connect to the CPU at `host` in `rack` and `slot` (slot 2 for S7-300/400, 1 for S7-1200/1500).
    pub fn connect(host: &str, rack: u8, slot: u8) -> Result<Client, Error> {
        Self::connect_with(host, rack, slot, ConnectOptions::default())
    }

    pub fn connect_with(
        host: &str,
        rack: u8,
        slot: u8,
        options: ConnectOptions,
    ) -> Result<Client, Error> {
        if options.remote_tsap.is_none() && (rack > 7 || slot > 31) {
            return Err(Error::InvalidArgument(format!(
                "rack {rack} or slot {slot} out of range (0-7, 0-31)"
            )));
        }
        let remote = options
            .remote_tsap
            .clone()
            .unwrap_or(Tsap::Word(remote_tsap(options.connection_type, rack, slot)));
        let mut client = Client {
            host: host.to_string(),
            options,
            remote,
            connection: None,
            pdu_length: 0,
            parallel: 1,
            reference: 0,
            exec_time: Duration::ZERO,
            on_done: None,
        };
        client.open()?;
        Ok(client)
    }

    /// Connect with explicit TSAPs (LOGO!, S7-200 and other non-rack/slot devices).
    pub fn connect_tsap(
        host: &str,
        local_tsap: u16,
        remote: Tsap,
        mut options: ConnectOptions,
    ) -> Result<Client, Error> {
        options.local_tsap = local_tsap;
        options.remote_tsap = Some(remote);
        Self::connect_with(host, 0, 0, options)
    }

    fn open(&mut self) -> Result<(), Error> {
        let settings = IsoSettings {
            local_tsap: self.options.local_tsap,
            remote_tsap: self.remote.clone(),
            tpdu_size_exponent: 0x0a,
            connect_timeout: self.options.connect_timeout,
            receive_timeout: self.options.receive_timeout,
            route: self.options.route.clone(),
        };
        let address = (self.host.as_str(), self.options.port)
            .to_socket_addrs()
            .map_err(|e| Error::Connection(format!("cannot resolve {}: {e}", self.host)))?
            .collect::<Vec<_>>();
        let mut conn = IsoConnection::connect(address.as_slice(), &settings)?;
        let reference = self.next_reference();
        let setup = s7::SetupCommunication {
            max_amq_caller: self.options.max_parallel.max(1),
            max_amq_callee: self.options.max_parallel.max(1),
            pdu_length: self.options.pdu_length,
        };
        conn.send(&s7::encode_setup_communication(reference, &setup)?)?;
        let reply = s7::decode_response(&conn.receive()?)?;
        let negotiated = s7::decode_setup_communication(reference, &reply)?;
        self.pdu_length = usize::from(negotiated.pdu_length);
        self.parallel = usize::from(
            negotiated
                .max_amq_caller
                .min(negotiated.max_amq_callee)
                .clamp(1, setup.max_amq_caller),
        );
        self.connection = Some(conn);
        Ok(())
    }

    /// How long the last read or write (area or multi-item) took, as native Snap7's
    /// `Cli_GetExecTime`; an asynchronous job sets it to the whole job's duration.
    pub fn exec_time(&self) -> Duration {
        self.exec_time
    }

    pub(crate) fn set_exec_time(&mut self, d: Duration) {
        self.exec_time = d;
    }

    fn timed<T>(&mut self, run: impl FnOnce(&mut Self) -> T) -> T {
        let began = Instant::now();
        let result = run(self);
        self.exec_time = began.elapsed();
        result
    }

    /// Read `count` elements (bytes, or counters/timers) of an area, split over as many requests as the PDU needs.
    pub fn read_area(
        &mut self,
        area: Area,
        db_number: u16,
        start: usize,
        count: usize,
    ) -> Result<Vec<u8>, Error> {
        self.timed(|c| c.read_area_untimed(area, db_number, start, count))
    }

    /// Write bytes (two per counter/timer) to an area, split over as many requests as the PDU needs.
    pub fn write_area(
        &mut self,
        area: Area,
        db_number: u16,
        start: usize,
        data: &[u8],
    ) -> Result<(), Error> {
        self.timed(|c| c.write_area_untimed(area, db_number, start, data))
    }

    /// Read several items with as few requests as fit the PDU (at most 20 items each).
    /// An item too large for one request is read on its own with [`Client::read_area`].
    /// Each result is the item's bytes or the PLC's return code for it.
    pub fn read_multi_vars(
        &mut self,
        items: &[ReadItem],
    ) -> Result<Vec<Result<Vec<u8>, Error>>, Error> {
        self.timed(|c| c.read_multi_vars_untimed(items))
    }

    /// Write several items with as few requests as fit the PDU (at most 20 items each).
    /// An item too large for one request is written on its own with [`Client::write_area`].
    pub fn write_multi_vars(
        &mut self,
        items: &[WriteItem],
    ) -> Result<Vec<Result<(), Error>>, Error> {
        self.timed(|c| c.write_multi_vars_untimed(items))
    }

    fn next_reference(&mut self) -> u16 {
        self.reference = self.reference.wrapping_add(1);
        if self.reference == 0 {
            self.reference = 1;
        }
        self.reference
    }

    /// The negotiated PDU length.
    pub fn pdu_length(&self) -> usize {
        self.pdu_length
    }

    pub fn is_connected(&self) -> bool {
        self.connection.is_some()
    }

    pub fn set_receive_timeout(&mut self, timeout: Duration) -> Result<(), Error> {
        self.options.receive_timeout = timeout;
        match &mut self.connection {
            Some(c) => c.set_receive_timeout(timeout),
            None => Ok(()),
        }
    }

    /// Close the connection.
    pub fn disconnect(&mut self) {
        if let Some(c) = self.connection.take() {
            c.close();
        }
    }

    /// Close and open the connection again.
    pub fn reconnect(&mut self) -> Result<(), Error> {
        self.disconnect();
        let mut delay = self.options.retry_delay;
        let mut last = None;
        for attempt in 0..=self.options.max_retries {
            if attempt > 0 {
                thread::sleep(delay);
                delay = (delay * 2).min(Duration::from_secs(30));
            }
            match self.open() {
                Ok(()) => return Ok(()),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or(Error::NotConnected))
    }

    /// Send one request PDU (built with the next reference) and return the reply PDU.
    /// A reply with an earlier reference (a stale answer) is skipped, at most three times.
    fn exchange_once(
        &mut self,
        build: &dyn Fn(u16) -> Result<Vec<u8>, Error>,
        sent: &mut bool,
    ) -> Result<Vec<u8>, Error> {
        let reference = self.next_reference();
        let request = build(reference)?;
        let conn = self.connection.as_mut().ok_or(Error::NotConnected)?;
        let result = (|| {
            conn.send(&request)?;
            *sent = true;
            for _ in 0..4 {
                let reply = conn.receive()?;
                match userdata::decode_pdu_reference(&reply) {
                    Ok(r) if r != reference && reference.wrapping_sub(r) < 0x8000 && r != 0 => {
                        continue;
                    }
                    _ => return Ok(reply),
                }
            }
            Err(Error::Connection("too many stale replies".into()))
        })();
        self.drop_lost_connection(&result);
        result
    }

    /// Exchange with automatic reconnection: `replay_safe` requests are sent again after a
    /// reconnect; others only when they never left.
    fn exchange(
        &mut self,
        build: &dyn Fn(u16) -> Result<Vec<u8>, Error>,
        replay_safe: bool,
    ) -> Result<Vec<u8>, Error> {
        if self.connection.is_none() && self.options.auto_reconnect {
            self.reconnect()?;
        }
        let mut sent = false;
        match self.exchange_once(build, &mut sent) {
            Err(e) if e.is_connection_lost() && self.options.auto_reconnect => {
                self.reconnect()?;
                if sent && !replay_safe {
                    return Err(Error::Connection(
                        "connection lost after the request was sent; it may have been carried out, so it was not \
                         sent again. The connection has been restored."
                            .into(),
                    ));
                }
                let mut again = false;
                self.exchange_once(build, &mut again)
            }
            other => other,
        }
    }

    fn job(
        &mut self,
        build: &dyn Fn(u16) -> Result<Vec<u8>, Error>,
        replay_safe: bool,
    ) -> Result<(u16, s7::Response), Error> {
        let reply = self.exchange(build, replay_safe)?;
        let response = s7::decode_response(&reply)?;
        Ok((response.reference, response))
    }

    /// Send `count` read requests and hand each reply to `handle`, which may see them out of order. As many requests
    /// are on their way at once as the PLC agreed to. After a connection lost with `auto_reconnect`, every request
    /// is sent again.
    fn read_jobs(
        &mut self,
        count: usize,
        build: &dyn Fn(usize, u16) -> Result<Vec<u8>, Error>,
        handle: &mut dyn FnMut(usize, s7::Response) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.connection.is_none() && self.options.auto_reconnect {
            self.reconnect()?;
        }
        if count <= 1 || self.parallel <= 1 {
            for i in 0..count {
                let (_, response) = self.job(&|r| build(i, r), true)?;
                handle(i, response)?;
            }
            return Ok(());
        }
        match self.read_jobs_once(count, build, handle) {
            Err(e) if e.is_connection_lost() && self.options.auto_reconnect => {
                self.reconnect()?;
                self.read_jobs_once(count, build, handle)
            }
            other => other,
        }
    }

    /// After a failure nothing more is sent, but the replies still on their way are read, so that the connection
    /// stays usable; the failure of the earliest request is returned.
    fn read_jobs_once(
        &mut self,
        count: usize,
        build: &dyn Fn(usize, u16) -> Result<Vec<u8>, Error>,
        handle: &mut dyn FnMut(usize, s7::Response) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut pending: Vec<(u16, usize)> = Vec::with_capacity(self.parallel);
        let mut failure: Option<(usize, Error)> = None;
        let fail = |i: usize, e: Error, failure: &mut Option<(usize, Error)>| {
            if failure.as_ref().is_none_or(|(first, _)| i < *first) {
                *failure = Some((i, e));
            }
        };
        let (mut next, mut stale) = (0, 0);
        loop {
            let mut burst = Vec::new();
            while next < count && failure.is_none() && pending.len() < self.parallel {
                let reference = self.next_reference();
                match build(next, reference) {
                    Ok(request) => burst.push(request),
                    Err(e) => {
                        fail(next, e, &mut failure);
                        break;
                    }
                }
                pending.push((reference, next));
                next += 1;
            }
            if pending.is_empty() {
                return failure.map_or(Ok(()), |(_, e)| Err(e));
            }
            let conn = self.connection.as_mut().ok_or(Error::NotConnected)?;
            let sent = if burst.is_empty() {
                Ok(())
            } else {
                conn.send_all(&burst)
            };
            let result = sent.and_then(|()| conn.receive());
            self.drop_lost_connection(&result);
            let reply = result?;
            let known = userdata::decode_pdu_reference(&reply)
                .ok()
                .and_then(|r| pending.iter().position(|&(p, _)| p == r));
            let Some(position) = known else {
                stale += 1;
                if stale > 3 {
                    let result = Err(Error::Connection("too many stale replies".into()));
                    self.drop_lost_connection(&result);
                    return result;
                }
                continue;
            };
            stale = 0;
            let (_, i) = pending.swap_remove(position);
            let handled = s7::decode_response(&reply)
                .map_err(Error::from)
                .and_then(|response| handle(i, response));
            if let Err(e) = handled {
                fail(i, e, &mut failure);
            }
        }
    }

    /// Exchange a raw S7 PDU (python-snap7's `iso_exchange_buffer`): the reply PDU is returned unchecked.
    pub fn iso_exchange_buffer(&mut self, pdu: &[u8]) -> Result<Vec<u8>, Error> {
        let conn = self.connection.as_mut().ok_or(Error::NotConnected)?;
        let result = conn.send(pdu).and_then(|()| conn.receive());
        self.drop_lost_connection(&result);
        result
    }

    /// Close the connection after a transport error or a timeout: a reply that arrives later
    /// would be read as the answer to another request.
    fn drop_lost_connection<T>(&mut self, result: &Result<T, Error>) {
        if let Err(e) = result
            && e.is_connection_lost()
        {
            self.disconnect();
        }
    }

    fn read_chunk(&self, area: Area) -> Result<usize, Error> {
        let width = area.element_size();
        let count = self.pdu_length.saturating_sub(READ_OVERHEAD).min(8191) / width;
        if count == 0 {
            return Err(Error::InvalidArgument(
                "negotiated PDU cannot hold one read element".into(),
            ));
        }
        Ok(count)
    }

    fn write_chunk(&self, area: Area) -> Result<usize, Error> {
        let width = area.element_size();
        let chunk = self.pdu_length.saturating_sub(WRITE_OVERHEAD).min(8191) / width * width;
        if chunk < width {
            return Err(Error::InvalidArgument(
                "negotiated PDU cannot hold one write element".into(),
            ));
        }
        Ok(chunk)
    }

    /// Read `count` elements (bytes, or counters/timers) of an area, split over as many requests as the PDU needs.
    fn read_area_untimed(
        &mut self,
        area: Area,
        db_number: u16,
        start: usize,
        count: usize,
    ) -> Result<Vec<u8>, Error> {
        let db = if area == Area::DataBlocks {
            db_number
        } else {
            0
        };
        if count == 0 {
            return Ok(Vec::new());
        }
        s7::validate_memory_range(&MemoryRange {
            area,
            db_number: db,
            start,
            count,
        })?;
        let chunk = self.read_chunk(area)?;
        let width = area.element_size();
        let part = |i: usize| MemoryRange {
            area,
            db_number: db,
            start: start + i * chunk,
            count: chunk.min(count - i * chunk),
        };
        let mut result = vec![0; count * width];
        self.read_jobs(
            count.div_ceil(chunk),
            &|i, r| Ok(s7::encode_area_read(r, &part(i))?),
            &mut |i, response| {
                let size = part(i).byte_size();
                let data = s7::decode_area_read(response.reference, area, size, &response)?;
                result[i * chunk * width..][..size].copy_from_slice(&data);
                Ok(())
            },
        )?;
        Ok(result)
    }

    /// Write bytes (two per counter/timer) to an area, split over as many requests as the PDU needs.
    fn write_area_untimed(
        &mut self,
        area: Area,
        db_number: u16,
        start: usize,
        data: &[u8],
    ) -> Result<(), Error> {
        let db = if area == Area::DataBlocks {
            db_number
        } else {
            0
        };
        let width = area.element_size();
        if !data.len().is_multiple_of(width) {
            return Err(Error::InvalidArgument(
                "write data length must be a multiple of the element width".into(),
            ));
        }
        if data.is_empty() {
            return Ok(());
        }
        s7::validate_memory_range(&MemoryRange {
            area,
            db_number: db,
            start,
            count: data.len() / width,
        })?;
        let chunk = self.write_chunk(area)?;
        let mut offset = 0;
        while offset < data.len() {
            let part = &data[offset..data.len().min(offset + chunk)];
            let range = MemoryRange {
                area,
                db_number: db,
                start: start + offset / width,
                count: part.len() / width,
            };
            let (reference, response) =
                self.job(&|r| Ok(s7::encode_area_write(r, &range, part)?), false)?;
            s7::decode_area_write(reference, &response)?;
            offset += part.len();
        }
        Ok(())
    }

    pub fn db_read(&mut self, db_number: u16, start: usize, size: usize) -> Result<Vec<u8>, Error> {
        self.read_area(Area::DataBlocks, db_number, start, size)
    }

    pub fn db_write(&mut self, db_number: u16, start: usize, data: &[u8]) -> Result<(), Error> {
        self.write_area(Area::DataBlocks, db_number, start, data)
    }

    /// The whole DB; `size` 0 takes it from the block info's MC7 size.
    pub fn db_get(&mut self, db_number: u16, size: usize) -> Result<Vec<u8>, Error> {
        let size = if size > 0 {
            size
        } else {
            self.db_size(db_number)?
        };
        self.db_read(db_number, 0, size)
    }

    /// Fill the DB with one byte; `size` 0 takes it from the block info's MC7 size.
    pub fn db_fill(&mut self, db_number: u16, filler: u8, size: usize) -> Result<(), Error> {
        let size = if size > 0 {
            size
        } else {
            self.db_size(db_number)?
        };
        self.db_write(db_number, 0, &vec![filler; size])
    }

    fn db_size(&mut self, db_number: u16) -> Result<usize, Error> {
        let info = self.get_block_info(BlockType::DB, usize::from(db_number))?;
        Ok(if info.mc7_size > 0 {
            usize::from(info.mc7_size)
        } else {
            65536
        })
    }

    /// Outputs (PA/Q).
    pub fn ab_read(&mut self, start: usize, size: usize) -> Result<Vec<u8>, Error> {
        self.read_area(Area::Outputs, 0, start, size)
    }
    pub fn ab_write(&mut self, start: usize, data: &[u8]) -> Result<(), Error> {
        self.write_area(Area::Outputs, 0, start, data)
    }
    /// Inputs (PE/I).
    pub fn eb_read(&mut self, start: usize, size: usize) -> Result<Vec<u8>, Error> {
        self.read_area(Area::Inputs, 0, start, size)
    }
    pub fn eb_write(&mut self, start: usize, data: &[u8]) -> Result<(), Error> {
        self.write_area(Area::Inputs, 0, start, data)
    }
    /// Markers (MK/M).
    pub fn mb_read(&mut self, start: usize, size: usize) -> Result<Vec<u8>, Error> {
        self.read_area(Area::Markers, 0, start, size)
    }
    pub fn mb_write(&mut self, start: usize, data: &[u8]) -> Result<(), Error> {
        self.write_area(Area::Markers, 0, start, data)
    }
    /// `count` timers from timer number `start`, two bytes each.
    pub fn tm_read(&mut self, start: usize, count: usize) -> Result<Vec<u8>, Error> {
        self.read_area(Area::Timers, 0, start, count)
    }
    pub fn tm_write(&mut self, start: usize, data: &[u8]) -> Result<(), Error> {
        self.write_area(Area::Timers, 0, start, data)
    }
    /// `count` counters from counter number `start`, two bytes each.
    pub fn ct_read(&mut self, start: usize, count: usize) -> Result<Vec<u8>, Error> {
        self.read_area(Area::Counters, 0, start, count)
    }
    pub fn ct_write(&mut self, start: usize, data: &[u8]) -> Result<(), Error> {
        self.write_area(Area::Counters, 0, start, data)
    }

    /// Read several items with as few requests as fit the PDU (at most 20 items each).
    /// An item too large for one request is read on its own with [`Client::read_area`].
    /// Each result is the item's bytes or the PLC's return code for it.
    fn read_multi_vars_untimed(
        &mut self,
        items: &[ReadItem],
    ) -> Result<Vec<Result<Vec<u8>, Error>>, Error> {
        let ranges: Vec<MemoryRange> = items
            .iter()
            .map(|i| MemoryRange {
                area: i.area,
                db_number: if i.area == Area::DataBlocks {
                    i.db_number
                } else {
                    0
                },
                start: i.start,
                count: i.count,
            })
            .collect();
        for r in &ranges {
            if r.count > 0 {
                s7::validate_memory_range(r)?;
            }
        }
        let mut results: Vec<Option<Result<Vec<u8>, Error>>> =
            (0..items.len()).map(|_| None).collect();
        let mut batch: Vec<usize> = Vec::new();
        let (mut request_size, mut reply_size) = (12usize, 14usize);
        let pdu = self.pdu_length;
        let mut batches: Vec<Vec<usize>> = Vec::new();
        for (i, r) in ranges.iter().enumerate() {
            let bytes = r.byte_size();
            if bytes == 0 {
                results[i] = Some(Ok(Vec::new()));
                continue;
            }
            let item_reply = 4 + bytes + bytes % 2;
            if 12 + 12 > pdu || 14 + item_reply > pdu {
                continue; // read alone below
            }
            if batch.len() == s7::MAX_ITEM_COUNT
                || request_size + 12 > pdu
                || reply_size + item_reply > pdu
            {
                batches.push(std::mem::take(&mut batch));
                request_size = 12;
                reply_size = 14;
            }
            batch.push(i);
            request_size += 12;
            reply_size += item_reply;
        }
        if !batch.is_empty() {
            batches.push(batch);
        }
        let parts: Vec<Vec<MemoryRange>> = batches
            .iter()
            .map(|b| b.iter().map(|&i| ranges[i]).collect())
            .collect();
        self.read_jobs(
            parts.len(),
            &|n, r| Ok(s7::encode_area_read_many(r, &parts[n])?),
            &mut |n, response| {
                let decoded = s7::decode_area_read_many(response.reference, &parts[n], &response)?;
                for (&i, d) in batches[n].iter().zip(decoded) {
                    results[i] = Some(match d {
                        ReadItemResult::Success(bytes) => Ok(bytes),
                        ReadItemResult::Failure(code) => Err(Error::ItemFailure { index: i, code }),
                    });
                }
                Ok(())
            },
        )?;
        for (i, slot) in results.iter_mut().enumerate() {
            if slot.is_none() {
                let r = ranges[i];
                *slot = Some(self.read_area(r.area, r.db_number, r.start, r.count));
            }
        }
        Ok(results
            .into_iter()
            .map(|r| r.unwrap_or(Err(Error::NotConnected)))
            .collect())
    }

    /// Write several items with as few requests as fit the PDU (at most 20 items each).
    /// An item too large for one request is written on its own with [`Client::write_area`].
    fn write_multi_vars_untimed(
        &mut self,
        items: &[WriteItem],
    ) -> Result<Vec<Result<(), Error>>, Error> {
        let mut prepared = Vec::with_capacity(items.len());
        for i in items {
            let width = i.area.element_size();
            if i.data.len() % width != 0 {
                return Err(Error::InvalidArgument(
                    "write data length must be a multiple of the element width".into(),
                ));
            }
            let range = MemoryRange {
                area: i.area,
                db_number: if i.area == Area::DataBlocks {
                    i.db_number
                } else {
                    0
                },
                start: i.start,
                count: i.data.len() / width,
            };
            if range.count > 0 {
                s7::validate_memory_range(&range)?;
            }
            prepared.push(s7::WriteItem {
                range,
                payload: i.data.clone(),
            });
        }
        let pdu = self.pdu_length;
        let mut results: Vec<Option<Result<(), Error>>> = (0..items.len()).map(|_| None).collect();
        let mut batches: Vec<Vec<usize>> = Vec::new();
        let mut batch = Vec::new();
        let mut size = 12usize;
        for (i, w) in prepared.iter().enumerate() {
            if w.payload.is_empty() {
                results[i] = Some(Ok(()));
                continue;
            }
            let cost = 12 + 4 + w.payload.len() + 1;
            if 12 + cost > pdu {
                continue;
            }
            if batch.len() == s7::MAX_ITEM_COUNT || size + cost > pdu {
                batches.push(std::mem::take(&mut batch));
                size = 12;
            }
            batch.push(i);
            size += cost;
        }
        if !batch.is_empty() {
            batches.push(batch);
        }
        for b in batches {
            let part: Vec<s7::WriteItem> = b.iter().map(|&i| prepared[i].clone()).collect();
            let (reference, response) =
                self.job(&|r| Ok(s7::encode_area_write_many(r, &part)?), false)?;
            let decoded = s7::decode_area_write_many(reference, part.len(), &response)?;
            for (&i, d) in b.iter().zip(decoded) {
                results[i] = Some(match d {
                    WriteItemResult::Success => Ok(()),
                    WriteItemResult::Failure(code) => Err(Error::ItemFailure { index: i, code }),
                });
            }
        }
        for (i, slot) in results.iter_mut().enumerate() {
            if slot.is_none() {
                let w = &prepared[i];
                *slot = Some(self.write_area(
                    w.range.area,
                    w.range.db_number,
                    w.range.start,
                    &w.payload,
                ));
            }
        }
        Ok(results
            .into_iter()
            .map(|r| r.unwrap_or(Err(Error::NotConnected)))
            .collect())
    }

    fn user_data(
        &mut self,
        build: &dyn Fn(u16) -> Result<Vec<u8>, Error>,
        group: u8,
        subfunction: u8,
        replay_safe: bool,
    ) -> Result<UserDataResponse, Error> {
        let reply = self.exchange(build, replay_safe)?;
        let reference = self.reference;
        Ok(userdata::decode_response(
            reference,
            group,
            subfunction,
            &reply,
        )?)
    }

    /// A segmented USER_DATA service: the first response and every continuation, payloads joined.
    fn user_data_segmented(
        &mut self,
        build: &dyn Fn(u16) -> Result<Vec<u8>, Error>,
        group: u8,
        subfunction: u8,
    ) -> Result<(UserDataResponse, Vec<u8>), Error> {
        let first = self.user_data(build, group, subfunction, true)?;
        let mut payload = first.payload.clone();
        let mut last = first.clone();
        let mut fragments = 0;
        while last.has_more_data {
            fragments += 1;
            if fragments > 1000 {
                return Err(Error::Connection(
                    "USER_DATA response exceeded the fragment limit".into(),
                ));
            }
            let sequence = last.sequence;
            let next = self.user_data(
                &|r| {
                    Ok(userdata::encode_continuation(
                        r,
                        group,
                        subfunction,
                        sequence,
                    )?)
                },
                group,
                subfunction,
                false, // the conversation ended with its connection
            )?;
            if next.data_unit_reference != first.data_unit_reference {
                return Err(Error::Decode(crate::DecodeError::field(
                    18,
                    format!(
                        "USER_DATA data-unit reference changed from {} to {}",
                        first.data_unit_reference, next.data_unit_reference
                    ),
                )));
            }
            payload.extend_from_slice(&next.payload);
            last = next;
        }
        Ok((first, payload))
    }

    /// The block counts by type.
    pub fn list_blocks(&mut self) -> Result<BlockCounts, Error> {
        let r = self.user_data(
            &|r| Ok(blocks::encode_list_blocks(r)?),
            userdata::BLOCKS_GROUP,
            blocks::LIST_BLOCKS,
            true,
        )?;
        Ok(blocks::decode_block_counts(&userdata::require_complete(
            &r,
        )?)?)
    }

    /// The numbers of the blocks of one type (at most `max_count`).
    pub fn list_blocks_of_type(
        &mut self,
        block_type: BlockType,
        max_count: usize,
    ) -> Result<Vec<u16>, Error> {
        let (_, payload) = self.user_data_segmented(
            &|r| Ok(blocks::encode_list_blocks_of_type(r, block_type)?),
            userdata::BLOCKS_GROUP,
            blocks::LIST_BLOCKS_OF_TYPE,
        )?;
        let entries = blocks::decode_block_entries(&payload)?;
        Ok(entries
            .into_iter()
            .take(max_count)
            .map(|e| e.number)
            .collect())
    }

    pub fn get_block_info(
        &mut self,
        block_type: BlockType,
        number: usize,
    ) -> Result<BlockInfo, Error> {
        let r = self.user_data(
            &|r| Ok(blocks::encode_get_block_info(r, block_type, number)?),
            userdata::BLOCKS_GROUP,
            blocks::BLOCK_INFO,
            true,
        )?;
        let info = blocks::decode_block_info(&userdata::require_complete(&r)?)?;
        if usize::from(info.number) != number {
            return Err(Error::Decode(crate::DecodeError::field(
                12,
                format!(
                    "block-info number mismatch: expected {number}, got {}",
                    info.number
                ),
            )));
        }
        Ok(info)
    }

    fn upload_block(&mut self, block_type: BlockType, number: usize) -> Result<Vec<u8>, Error> {
        let (reference, response) = self.job(
            &|r| Ok(blocks::encode_start_upload(r, block_type, number)?),
            true,
        )?;
        let start = blocks::decode_start_upload(reference, &response)?;
        let id = start.upload_id;
        let mut data = Vec::new();
        let mut done = false;
        for _ in 0..1000 {
            let (reference, response) = self.job(&|r| Ok(blocks::encode_upload(r, id)?), false)?; // the upload ended with its connection
            let fragment = blocks::decode_upload_fragment(reference, &response)?;
            data.extend_from_slice(&fragment.data);
            if fragment.is_last {
                done = true;
                break;
            }
        }
        if !done {
            return Err(Error::Connection(
                "upload exceeded the fragment limit".into(),
            ));
        }
        let (reference, response) = self.job(&|r| Ok(blocks::encode_end_upload(r, id)?), false)?;
        blocks::decode_end_upload(reference, &response)?;
        Ok(data)
    }

    /// Upload a DB's MC7 code: as many bytes after the 36-byte compact block header as the header declares (a
    /// footer follows them), as python-snap7's `upload` returns it.
    pub fn upload(&mut self, number: usize) -> Result<Vec<u8>, Error> {
        let data = self.upload_block(BlockType::DB, number)?;
        if data.len() < 36 {
            return Err(protocol_error(
                "first upload response is missing its compact block header",
            ));
        }
        let size = usize::from(u16::from_be_bytes([data[34], data[35]]));
        if 36 + size > data.len() {
            return Err(protocol_error(format!(
                "uploaded block declares {size} bytes of MC7 code but holds {}",
                data.len() - 36
            )));
        }
        Ok(data[36..36 + size].to_vec())
    }

    /// Upload a whole block, header and footer included.
    pub fn full_upload(&mut self, block_type: BlockType, number: usize) -> Result<Vec<u8>, Error> {
        self.upload_block(block_type, number)
    }

    /// Download a DB: request download, then answer the PLC's download-block jobs with
    /// fragments and its download-ended job. `number` `None` takes it from bytes 6-7 of the block.
    pub fn download(&mut self, data: &[u8], number: Option<usize>) -> Result<(), Error> {
        let number = number.unwrap_or_else(|| {
            if data.len() >= 8 {
                usize::from(u16::from_be_bytes([data[6], data[7]]))
            } else {
                1
            }
        });
        let mc7 = if data.len() >= 36 && data[2] == 1 && data[4] == 5 {
            usize::from(u16::from_be_bytes([data[34], data[35]]))
        } else if data.len() >= 36 {
            data.len() - 36
        } else {
            data.len()
        };
        let (reference, response) = self.job(
            &|r| {
                Ok(blocks::encode_request_download(
                    r,
                    BlockType::DB,
                    number,
                    data.len(),
                    mc7,
                )?)
            },
            false,
        )?;
        blocks::decode_request_download_ack(reference, &response)?;
        let result = self.download_fragments(data, number);
        if result.is_err() {
            self.disconnect();
        }
        result
    }

    fn download_fragments(&mut self, data: &[u8], number: usize) -> Result<(), Error> {
        let max_slice = self.pdu_length.saturating_sub(18);
        if max_slice == 0 {
            return Err(Error::InvalidArgument(
                "negotiated PDU is too small for download".into(),
            ));
        }
        let conn = self.connection.as_mut().ok_or(Error::NotConnected)?;
        let mut offset = 0;
        loop {
            let job = s7::decode_job(&conn.receive()?)?;
            blocks::validate_download_service_request(
                &job,
                blocks::DOWNLOAD_FUNCTION,
                BlockType::DB,
                number,
            )?;
            let fragment = &data[offset..data.len().min(offset + max_slice)];
            offset += fragment.len();
            let last = offset == data.len();
            conn.send(&blocks::encode_download_fragment_response(
                job.reference,
                last,
                fragment,
            )?)?;
            if last {
                break;
            }
        }
        let job = s7::decode_job(&conn.receive()?)?;
        blocks::validate_download_service_request(
            &job,
            blocks::DOWNLOAD_ENDED_FUNCTION,
            BlockType::DB,
            number,
        )?;
        conn.send(&blocks::encode_download_ended_response(job.reference)?)?;
        Ok(())
    }

    fn control(
        &mut self,
        function: u8,
        build: &dyn Fn(u16) -> Result<Vec<u8>, Error>,
    ) -> Result<(), Error> {
        let (reference, response) = self.job(build, false)?;
        Ok(userdata::decode_plc_control(
            reference, function, &response,
        )?)
    }

    /// Delete a block (PI service `_DELE`).
    pub fn delete(&mut self, block_type: BlockType, number: usize) -> Result<(), Error> {
        self.control(userdata::START_FUNCTION, &|r| {
            Ok(blocks::encode_delete_block(r, block_type, number)?)
        })
    }

    pub fn plc_stop(&mut self) -> Result<(), Error> {
        self.control(userdata::STOP_FUNCTION, &|r| {
            Ok(userdata::encode_plc_stop(r)?)
        })
    }

    pub fn plc_hot_start(&mut self) -> Result<(), Error> {
        self.control(userdata::START_FUNCTION, &|r| {
            Ok(userdata::encode_plc_hot_start(r)?)
        })
    }

    pub fn plc_cold_start(&mut self) -> Result<(), Error> {
        self.control(userdata::START_FUNCTION, &|r| {
            Ok(userdata::encode_plc_cold_start(r)?)
        })
    }

    /// Compress the PLC memory (PI service `_GARB`).
    pub fn compress(&mut self) -> Result<(), Error> {
        self.control(userdata::START_FUNCTION, &|r| {
            Ok(blocks::encode_compress(r)?)
        })
    }

    /// Copy RAM to ROM (PI service `_MODU`).
    pub fn copy_ram_to_rom(&mut self) -> Result<(), Error> {
        self.control(userdata::START_FUNCTION, &|r| {
            Ok(blocks::encode_copy_ram_to_rom(r)?)
        })
    }

    pub fn get_plc_datetime(&mut self) -> Result<PlcDateTime, Error> {
        let r = self.user_data(
            &|r| Ok(userdata::encode_read_clock(r)?),
            userdata::CLOCK_GROUP,
            userdata::READ_CLOCK,
            true,
        )?;
        Ok(userdata::decode_plc_date_time(
            &userdata::require_complete(&r)?,
        )?)
    }

    pub fn set_plc_datetime(&mut self, value: &PlcDateTime) -> Result<(), Error> {
        let payload = userdata::encode_plc_date_time(value)?;
        let r = self.user_data(
            &|r| Ok(userdata::encode_set_clock(r, &payload)?),
            userdata::CLOCK_GROUP,
            userdata::SET_CLOCK,
            false,
        )?;
        userdata::require_complete(&r)?;
        Ok(())
    }

    /// Set the PLC clock to this machine's local time.
    #[cfg(feature = "local-time")]
    pub fn set_plc_system_datetime(&mut self) -> Result<(), Error> {
        self.set_plc_datetime(&PlcDateTime::now_local())
    }

    /// Unlock a password-protected CPU for this session (at most 8 ASCII characters).
    pub fn set_session_password(&mut self, password: &str) -> Result<(), Error> {
        let encoded = userdata::encode_password(password)?;
        let r = self.user_data(
            &|r| Ok(userdata::encode_set_password(r, &encoded)?),
            userdata::SECURITY_GROUP,
            userdata::ENTER_PASSWORD,
            true,
        )?;
        userdata::require_complete(&r)?;
        Ok(())
    }

    pub fn clear_session_password(&mut self) -> Result<(), Error> {
        let r = self.user_data(
            &|r| Ok(userdata::encode_clear_password(r)?),
            userdata::SECURITY_GROUP,
            userdata::CLEAR_PASSWORD,
            true,
        )?;
        userdata::require_complete(&r)?;
        Ok(())
    }

    /// Read an SZL as the bytes python-snap7's `read_szl` returns: LENTHDR, N_DR, then the records
    /// (every fragment joined).
    pub fn read_szl_raw(&mut self, id: u16, index: u16) -> Result<Vec<u8>, Error> {
        let (_, payload) = self.user_data_segmented(
            &|r| Ok(userdata::encode_read_szl(r, id, index)?),
            userdata::SZL_GROUP,
            userdata::READ_SZL,
        )?;
        let (_, _, rest) = userdata::decode_szl_first(&payload)?;
        Ok(rest)
    }

    /// Read an SZL and check that its header describes exactly the records sent.
    pub fn read_szl(&mut self, id: u16, index: u16) -> Result<Szl, Error> {
        let (_, payload) = self.user_data_segmented(
            &|r| Ok(userdata::encode_read_szl(r, id, index)?),
            userdata::SZL_GROUP,
            userdata::READ_SZL,
        )?;
        let (rid, rindex, rest) = userdata::decode_szl_first(&payload)?;
        Ok(userdata::decode_szl(rid, rindex, &rest)?)
    }

    /// The SZL IDs the CPU has (SZL 0x0000), two big-endian bytes each, without the SZL header, as python-snap7's
    /// `read_szl_list` returns them.
    pub fn read_szl_list(&mut self) -> Result<Vec<u8>, Error> {
        let data = self.read_szl_raw(0x0000, 0)?;
        if data.len() < 4 {
            return Err(protocol_error(format!(
                "SZL 0x0000 reply too short for its header: {} bytes",
                data.len()
            )));
        }
        let record_length = u16::from_be_bytes([data[0], data[1]]);
        let count = usize::from(u16::from_be_bytes([data[2], data[3]]));
        if record_length != 2 {
            return Err(protocol_error(format!(
                "SZL 0x0000 record length is {record_length}, expected 2"
            )));
        }
        if data.len() < 4 + 2 * count {
            return Err(protocol_error(format!(
                "SZL 0x0000 announces {count} IDs but holds {}",
                (data.len() - 4) / 2
            )));
        }
        Ok(data[4..4 + 2 * count].to_vec())
    }

    /// CPU identification (SZL 0x001C), as python-snap7's `get_cpu_info` reads it.
    pub fn get_cpu_info(&mut self) -> Result<szl::CpuInfo, Error> {
        Ok(szl::cpu_info(&self.read_szl_raw(0x001c, 0)?))
    }

    /// The CPU state (SZL 0x0424).
    pub fn get_cpu_state(&mut self) -> Result<CpuState, Error> {
        let raw = self.read_szl_raw(0x0424, 0)?;
        match szl::cpu_state(&raw) {
            Some(szl::CpuStatus::Run) => Ok(CpuState::Running),
            Some(szl::CpuStatus::Stop) => Ok(CpuState::Stopped),
            Some(szl::CpuStatus::Unknown) => Ok(CpuState::Unknown),
            None => Err(Error::Decode(crate::DecodeError::field(
                0,
                "SZL 0x0424 reply is too short",
            ))),
        }
    }

    /// Communication processor limits (SZL 0x0131 index 1).
    pub fn get_cp_info(&mut self) -> Result<szl::CpInfo, Error> {
        Ok(szl::cp_info(&self.read_szl_raw(0x0131, 0x0001)?))
    }

    /// Order code and firmware version (SZL 0x0011).
    pub fn get_order_code(&mut self) -> Result<szl::OrderCode, Error> {
        Ok(szl::order_code(&self.read_szl_raw(0x0011, 0)?))
    }

    /// Protection levels (SZL 0x0232 index 4).
    pub fn get_protection(&mut self) -> Result<szl::Protection, Error> {
        Ok(szl::protection(&self.read_szl_raw(0x0232, 0x0004)?))
    }

    /// The diagnostic buffer (SZL 0x00A0), newest first.
    pub fn read_diagnostic_buffer(&mut self) -> Result<Vec<szl::DiagnosticEntry>, Error> {
        let szl = self.read_szl(0x00a0, 0)?;
        Ok(szl::parse_diagnostic_buffer(&szl)?)
    }

    /// Which process image partitions are assigned to which OBs (SZL 0x0025), or only those of `ob`
    /// (SZL 0x0225). S7-300/S7-400 CPUs answer it; S7-1200/S7-1500 CPUs refuse it.
    pub fn read_process_image_partitions(
        &mut self,
        ob: Option<u16>,
    ) -> Result<Vec<szl::ProcessImagePartition>, Error> {
        let szl = match ob {
            None => self.read_szl(0x0025, 0)?,
            Some(ob) => self.read_szl(0x0225, ob)?,
        };
        Ok(szl::parse_process_image_partitions(&szl)?)
    }

    /// Set or clear one bit of the inputs or outputs (read-modify-write of the process image).
    pub fn force_bit(
        &mut self,
        area: Area,
        byte_offset: usize,
        bit: u8,
        value: bool,
    ) -> Result<(), Error> {
        if !matches!(area, Area::Inputs | Area::Outputs) {
            return Err(Error::InvalidArgument(
                "force is only supported for inputs and outputs".into(),
            ));
        }
        if bit > 7 {
            return Err(Error::InvalidArgument(format!(
                "bit must be 0-7, got {bit}"
            )));
        }
        let mut current = self.read_area(area, 0, byte_offset, 1)?;
        if value {
            current[0] |= 1 << bit;
        } else {
            current[0] &= !(1 << bit);
        }
        self.write_area(area, 0, byte_offset, &current)
    }

    /// Clear a bit set with [`Client::force_bit`].
    pub fn cancel_force(&mut self, area: Area, byte_offset: usize, bit: u8) -> Result<(), Error> {
        self.force_bit(area, byte_offset, bit, false)
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.disconnect();
    }
}
