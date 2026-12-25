//! Native Snap7's asynchronous client calls (`Cli_AsDBRead` and the others).
//!
//! An asynchronous call moves the [`Client`] onto a thread of its own and returns an [`AsyncJob`].
//! While the job runs, nothing else can use the client, as in Snap7, where a client is busy until its
//! job completes; [`AsyncJob::wait`] hands the client back with the job's result.
//!
//! ```no_run
//! # fn main() -> Result<(), s7::Error> {
//! let client = s7::Client::connect("192.168.0.1", 0, 1)?;
//! let job = client.as_db_read(1, 0, 4);
//! // ... other work ...
//! let (client, data) = job.wait();
//! let data = data?;
//! # drop((client, data)); Ok(()) }
//! ```

use std::fmt;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use crate::blocks::BlockType;
use crate::client::Client;
use crate::error::Error;
use crate::s7::Area;
use crate::userdata::Szl;

/// An asynchronous job's operation, with native Snap7's operation code (`s7opReadArea` and the
/// others in `s7_micro_client.h`), as its completion callback receives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum Op {
    ReadArea = 1,
    WriteArea = 2,
    DbGet = 5,
    Upload = 6,
    Download = 7,
    ListBlocksOfType = 11,
    ReadSzlList = 12,
    ReadSzl = 13,
    CopyRamToRom = 22,
    Compress = 23,
    DbFill = 28,
}

impl Op {
    /// Snap7's operation code.
    pub fn code(self) -> u8 {
        self as u8
    }
}

type Callback = Box<dyn FnMut(Op, Option<&Error>) + Send>;

/// The completion callback a client keeps (`Cli_SetAsCallback`).
pub(crate) struct AsCallback(Callback);

impl fmt::Debug for AsCallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AsCallback")
    }
}

/// An operation running on a thread of its own (native Snap7's asynchronous calls).
#[derive(Debug)]
pub struct AsyncJob<T> {
    op: Op,
    receiver: Receiver<(Client, Result<T, Error>)>,
    finished: Option<(Client, Result<T, Error>)>,
}

impl<T> AsyncJob<T> {
    /// The job's operation.
    pub fn op(&self) -> Op {
        self.op
    }

    fn take(&mut self, received: Result<(Client, Result<T, Error>), ()>) -> bool {
        match received {
            Ok(done) => {
                self.finished = Some(done);
                true
            }
            Err(()) => false,
        }
    }

    /// Whether the job has completed, without waiting (`Cli_CheckAsCompletion`).
    pub fn is_done(&mut self) -> bool {
        if self.finished.is_some() {
            return true;
        }
        match self.receiver.try_recv() {
            Ok(done) => self.take(Ok(done)),
            Err(TryRecvError::Empty) => false,
            Err(TryRecvError::Disconnected) => panic!("asynchronous job thread panicked"),
        }
    }

    /// Wait at most `timeout` for the job (`Cli_WaitAsCompletion`); true when it has completed.
    pub fn wait_timeout(&mut self, timeout: Duration) -> bool {
        if self.finished.is_some() {
            return true;
        }
        match self.receiver.recv_timeout(timeout) {
            Ok(done) => self.take(Ok(done)),
            Err(RecvTimeoutError::Timeout) => false,
            Err(RecvTimeoutError::Disconnected) => panic!("asynchronous job thread panicked"),
        }
    }

    /// Wait for the job; returns the client and the job's result.
    ///
    /// # Panics
    ///
    /// When the job's thread panicked (the completion callback, for instance).
    pub fn wait(mut self) -> (Client, Result<T, Error>) {
        if let Some(done) = self.finished.take() {
            return done;
        }
        self.receiver
            .recv()
            .expect("asynchronous job thread panicked")
    }
}

impl Client {
    /// Set the function called on the job's thread when an asynchronous job completes, with its
    /// operation and error, if any (`Cli_SetAsCallback`).
    pub fn set_as_callback(&mut self, callback: impl FnMut(Op, Option<&Error>) + Send + 'static) {
        self.on_done = Some(AsCallback(Box::new(callback)));
    }

    /// Remove the completion callback.
    pub fn clear_as_callback(&mut self) {
        self.on_done = None;
    }

    /// Run `run` on a thread of its own as an asynchronous job of operation `op`: the building
    /// block of the `as_*` methods, for any other operation.
    pub fn spawn_job<T, F>(self, op: Op, run: F) -> AsyncJob<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Client) -> Result<T, Error> + Send + 'static,
    {
        let (sender, receiver) = mpsc::sync_channel(1);
        let mut client = self;
        thread::spawn(move || {
            let began = Instant::now();
            let result = run(&mut client);
            client.set_exec_time(began.elapsed());
            if let Some(AsCallback(callback)) = client.on_done.as_mut() {
                callback(op, result.as_ref().err());
            }
            let _ = sender.send((client, result));
        });
        AsyncJob {
            op,
            receiver,
            finished: None,
        }
    }

    /// [`Client::read_area`] as an asynchronous job (`Cli_AsReadArea`).
    pub fn as_read_area(
        self,
        area: Area,
        db_number: u16,
        start: usize,
        count: usize,
    ) -> AsyncJob<Vec<u8>> {
        self.spawn_job(Op::ReadArea, move |c| {
            c.read_area(area, db_number, start, count)
        })
    }

    /// [`Client::write_area`] as an asynchronous job (`Cli_AsWriteArea`).
    pub fn as_write_area(
        self,
        area: Area,
        db_number: u16,
        start: usize,
        data: Vec<u8>,
    ) -> AsyncJob<()> {
        self.spawn_job(Op::WriteArea, move |c| {
            c.write_area(area, db_number, start, &data)
        })
    }

    /// `Cli_AsDBRead`.
    pub fn as_db_read(self, db_number: u16, start: usize, size: usize) -> AsyncJob<Vec<u8>> {
        self.as_read_area(Area::DataBlocks, db_number, start, size)
    }

    /// `Cli_AsDBWrite`.
    pub fn as_db_write(self, db_number: u16, start: usize, data: Vec<u8>) -> AsyncJob<()> {
        self.as_write_area(Area::DataBlocks, db_number, start, data)
    }

    /// `Cli_AsEBRead` (process inputs).
    pub fn as_eb_read(self, start: usize, size: usize) -> AsyncJob<Vec<u8>> {
        self.as_read_area(Area::Inputs, 0, start, size)
    }

    /// `Cli_AsEBWrite`.
    pub fn as_eb_write(self, start: usize, data: Vec<u8>) -> AsyncJob<()> {
        self.as_write_area(Area::Inputs, 0, start, data)
    }

    /// `Cli_AsABRead` (process outputs).
    pub fn as_ab_read(self, start: usize, size: usize) -> AsyncJob<Vec<u8>> {
        self.as_read_area(Area::Outputs, 0, start, size)
    }

    /// `Cli_AsABWrite`.
    pub fn as_ab_write(self, start: usize, data: Vec<u8>) -> AsyncJob<()> {
        self.as_write_area(Area::Outputs, 0, start, data)
    }

    /// `Cli_AsMBRead` (merkers).
    pub fn as_mb_read(self, start: usize, size: usize) -> AsyncJob<Vec<u8>> {
        self.as_read_area(Area::Markers, 0, start, size)
    }

    /// `Cli_AsMBWrite`.
    pub fn as_mb_write(self, start: usize, data: Vec<u8>) -> AsyncJob<()> {
        self.as_write_area(Area::Markers, 0, start, data)
    }

    /// `Cli_AsTMRead` (`count` timers, two bytes each).
    pub fn as_tm_read(self, start: usize, count: usize) -> AsyncJob<Vec<u8>> {
        self.as_read_area(Area::Timers, 0, start, count)
    }

    /// `Cli_AsTMWrite`.
    pub fn as_tm_write(self, start: usize, data: Vec<u8>) -> AsyncJob<()> {
        self.as_write_area(Area::Timers, 0, start, data)
    }

    /// `Cli_AsCTRead` (`count` counters, two bytes each).
    pub fn as_ct_read(self, start: usize, count: usize) -> AsyncJob<Vec<u8>> {
        self.as_read_area(Area::Counters, 0, start, count)
    }

    /// `Cli_AsCTWrite`.
    pub fn as_ct_write(self, start: usize, data: Vec<u8>) -> AsyncJob<()> {
        self.as_write_area(Area::Counters, 0, start, data)
    }

    /// [`Client::db_get`] as an asynchronous job (`Cli_AsDBGet`).
    pub fn as_db_get(self, db_number: u16, size: usize) -> AsyncJob<Vec<u8>> {
        self.spawn_job(Op::DbGet, move |c| c.db_get(db_number, size))
    }

    /// [`Client::db_fill`] as an asynchronous job (`Cli_AsDBFill`).
    pub fn as_db_fill(self, db_number: u16, filler: u8, size: usize) -> AsyncJob<()> {
        self.spawn_job(Op::DbFill, move |c| c.db_fill(db_number, filler, size))
    }

    /// [`Client::read_szl`] as an asynchronous job (`Cli_AsReadSZL`).
    pub fn as_read_szl(self, id: u16, index: u16) -> AsyncJob<Szl> {
        self.spawn_job(Op::ReadSzl, move |c| c.read_szl(id, index))
    }

    /// [`Client::read_szl_list`] as an asynchronous job (`Cli_AsReadSZLList`).
    pub fn as_read_szl_list(self) -> AsyncJob<Vec<u8>> {
        self.spawn_job(Op::ReadSzlList, |c| c.read_szl_list())
    }

    /// [`Client::list_blocks_of_type`] as an asynchronous job (`Cli_AsListBlocksOfType`).
    pub fn as_list_blocks_of_type(
        self,
        block_type: BlockType,
        max_count: usize,
    ) -> AsyncJob<Vec<u16>> {
        self.spawn_job(Op::ListBlocksOfType, move |c| {
            c.list_blocks_of_type(block_type, max_count)
        })
    }

    /// [`Client::full_upload`] as an asynchronous job (`Cli_AsFullUpload`).
    pub fn as_full_upload(self, block_type: BlockType, number: usize) -> AsyncJob<Vec<u8>> {
        self.spawn_job(Op::Upload, move |c| c.full_upload(block_type, number))
    }

    /// [`Client::upload`] as an asynchronous job (`Cli_AsUpload`).
    pub fn as_upload(self, number: usize) -> AsyncJob<Vec<u8>> {
        self.spawn_job(Op::Upload, move |c| c.upload(number))
    }

    /// [`Client::download`] as an asynchronous job (`Cli_AsDownload`).
    pub fn as_download(self, data: Vec<u8>, number: Option<usize>) -> AsyncJob<()> {
        self.spawn_job(Op::Download, move |c| c.download(&data, number))
    }

    /// [`Client::copy_ram_to_rom`] as an asynchronous job (`Cli_AsCopyRamToRom`).
    pub fn as_copy_ram_to_rom(self) -> AsyncJob<()> {
        self.spawn_job(Op::CopyRamToRom, |c| c.copy_ram_to_rom())
    }

    /// [`Client::compress`] as an asynchronous job (`Cli_AsCompress`).
    pub fn as_compress(self) -> AsyncJob<()> {
        self.spawn_job(Op::Compress, |c| c.compress())
    }
}
