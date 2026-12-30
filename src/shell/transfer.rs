//! Pipelined file transfer for `get` and `put`, shared by every NFS version.
//!
//! A transfer that waits for each READ or WRITE reply before sending the next
//! request is bound by round-trip time, not bandwidth: at a few hundred
//! microseconds per round trip, 64 KiB at a time cannot pass a few hundred
//! MB/s no matter how fast the link is. Three things lift that ceiling:
//!
//! * **Several requests in flight.** Up to [`pipeline_depth`] calls run at
//!   once, or [`FAR_PIPELINE_DEPTH`] to a server that is far away, each on
//!   its own pooled connection, and their results are consumed in file
//!   order.
//! * **The server's transfer size.** [`ShellOps::io_sizes`] reports what the
//!   server prefers (1 MiB on Linux) instead of a fixed 64 KiB.
//! * **Unstable writes.** A disk-backed server syncs on every `FILE_SYNC`
//!   write. Writing `UNSTABLE` and committing once at the end (RFC 1813
//!   sec. 3.3.7 and 3.3.21, RFC 7530 sec. 16.36) moves that cost to a single
//!   COMMIT, and the write verifiers prove nothing was lost in between.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::future::poll_fn;
use std::io::Read as _;
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use indicatif::ProgressBar;
use tokio::sync::Semaphore;
use tokio::sync::mpsc::{Receiver, Sender};

use super::ops::{READ_ALL_MAX, ReadReply, ShellHandle, ShellOps, WriteReply};

/// Bytes one file's transfer aims to keep in flight to a server that answers
/// quickly: enough to cover the bandwidth-delay product of a fast LAN, so
/// the link and not the round trip sets the pace. Measured against Linux
/// servers on such a link, more in flight than this is slower, not faster:
/// the extra calls queue behind the server's threads.
const TARGET_IN_FLIGHT: u64 = 4 * 1024 * 1024;

/// Fewest calls one file's transfer keeps in flight, however large each is.
const MIN_PIPELINE_DEPTH: usize = 4;

/// Most calls a command keeps in flight to a server that answers quickly.
///
/// Each runs on its own pooled connection. On a fast link the server's
/// threads and this process are what limit a command, and more calls than
/// this only queue behind them.
pub(crate) const MAX_PIPELINE_DEPTH: usize = 16;

/// Calls to keep in flight for `chunk`-byte READs or WRITEs of one file, to
/// a server that answers quickly: about [`TARGET_IN_FLIGHT`] bytes' worth,
/// within [`MIN_PIPELINE_DEPTH`]..=[`MAX_PIPELINE_DEPTH`]. 1 MiB chunks get
/// 4, 512 KiB chunks 8, NFSv2's 8 KiB chunks 16.
pub(crate) fn pipeline_depth(chunk: u32) -> usize {
    let wanted = TARGET_IN_FLIGHT.div_ceil(u64::from(chunk.max(1)));
    usize::try_from(wanted).unwrap_or(MAX_PIPELINE_DEPTH).clamp(MIN_PIPELINE_DEPTH, MAX_PIPELINE_DEPTH)
}

/// Calls a command keeps in flight to a server whose replies take
/// [`FAR_ROUND_TRIP`] or longer.
///
/// There a call spends nearly all its time on the wire, so the calls in
/// flight are the throughput: twice as many move twice as much, and the
/// server sees no more work at any moment than it would from a near client.
/// The shell's pool keeps this many idle connections per identity; with
/// fewer, the surplus would be closed when handed back and opened again by
/// the next call.
pub(crate) const FAR_PIPELINE_DEPTH: usize = 32;

/// The round trip from which a server counts as far away: well above what a
/// loaded server on the same network takes to answer a small call, and
/// below a VPN or WAN hop.
pub(crate) const FAR_ROUND_TRIP: Duration = Duration::from_millis(5);

/// Whether the fastest reply seen from the server took [`FAR_ROUND_TRIP`]
/// or longer.
fn is_far<O: ShellOps>(ops: &O) -> bool {
    ops.round_trip().is_some_and(|fastest| fastest >= FAR_ROUND_TRIP)
}

/// Calls a tree command (`find`, `grep -r`, `get -r`) keeps in flight,
/// listings and small files: one when a delay between calls is configured,
/// otherwise as many as the server's distance calls for.
pub(crate) fn calls_in_flight<O: ShellOps>(ops: &O) -> usize {
    if ops.paced() {
        1
    } else if is_far(ops) {
        FAR_PIPELINE_DEPTH
    } else {
        MAX_PIPELINE_DEPTH
    }
}

/// READs or WRITEs of `chunk` bytes one file's transfer keeps in flight:
/// one when a delay between calls is configured, [`FAR_PIPELINE_DEPTH`] to
/// a far server, and [`pipeline_depth`] to a near one.
fn transfer_depth<O: ShellOps>(ops: &O, chunk: u32) -> usize {
    if ops.paced() {
        1
    } else if is_far(ops) {
        FAR_PIPELINE_DEPTH
    } else {
        pipeline_depth(chunk)
    }
}

/// How many decoded chunks may queue for the local writer before the
/// transfer waits for it.
pub(crate) const SINK_QUEUE: usize = MAX_PIPELINE_DEPTH;

/// A cap on calls in flight, shared by everything one command has going.
///
/// A single file stays within its own depth, but a recursive
/// transfer moves several files at once and lists directories meanwhile, and
/// their calls together must stay within the pool's idle connections or the
/// surplus is closed and reopened. A call takes a permit for exactly as long
/// as it is in flight, never while waiting on another, so permits cannot
/// deadlock.
pub(crate) type Budget = Semaphore;

/// A budget for one file: as many calls as any window would issue.
pub(crate) fn single_file_budget() -> Budget {
    Semaphore::new(FAR_PIPELINE_DEPTH)
}

/// Run `call` holding one permit of `budget`.
pub(crate) async fn limited<T>(budget: &Budget, call: impl Future<Output = T>) -> T {
    // The semaphore is never closed, so `acquire` cannot fail; if it somehow
    // did, running unthrottled is still correct.
    let _permit = budget.acquire().await.ok();
    call.await
}

/// A budget for the calls that complete one entry of a listing each, across
/// every listing a command has in flight.
pub(crate) fn per_entry_budget(paced: bool) -> Budget {
    Semaphore::new(if paced { 1 } else { MAX_PIPELINE_DEPTH })
}

/// Run `jobs` with up to `depth` at once and return their outputs in order.
pub(crate) async fn run_concurrently<T>(depth: usize, jobs: impl IntoIterator<Item = impl Future<Output = T> + Send + '_>) -> Vec<T> {
    let mut window = Window::new();
    let mut outputs = Vec::new();
    for job in jobs {
        if window.len() >= depth.max(1)
            && let Some(output) = window.next().await
        {
            outputs.push(output);
        }
        window.push(job);
    }
    while let Some(output) = window.next().await {
        outputs.push(output);
    }
    outputs
}

/// One in-flight call and, once it has finished, its output.
pub(crate) struct Slot<'a, T> {
    future: Option<Pin<Box<dyn Future<Output = T> + Send + 'a>>>,
    output: Option<T>,
}

/// Outputs a window keeps for an earlier call to finish, for each call it
/// may have in flight. Each is one READ's data or one WRITE's piece, so this
/// bounds the memory a transfer holds while it waits.
const HELD_PER_CALL: usize = 2;

/// What a transfer gets when it waits on its window.
enum Turn<T> {
    /// The oldest call's output.
    Output(T),
    /// A later call has finished: there is room to start another.
    Room,
    /// Nothing is in flight.
    Empty,
}

/// Futures that run concurrently but hand back their outputs in the order
/// they were pushed.
///
/// Every unfinished future is polled whenever the task wakes, so all of them
/// make progress while the caller waits on the oldest.
pub(crate) struct Window<'a, T> {
    slots: VecDeque<Slot<'a, T>>,
}

impl<'a, T> Window<'a, T> {
    pub(crate) const fn new() -> Self {
        Self { slots: VecDeque::new() }
    }

    pub(crate) fn len(&self) -> usize {
        self.slots.len()
    }

    /// Calls that had not finished when the window was last polled.
    fn in_flight(&self) -> usize {
        self.slots.iter().filter(|slot| slot.future.is_some()).count()
    }

    /// Whether another call may start: fewer than `depth` are in flight,
    /// and the outputs kept for an earlier call to finish stay within
    /// [`HELD_PER_CALL`] times that.
    fn has_room(&self, depth: usize) -> bool {
        self.in_flight() < depth && self.len() < depth.saturating_mul(HELD_PER_CALL)
    }

    /// Wait for the oldest call's output or, when `more` calls are waiting
    /// to start, for a later call to finish and leave room for one.
    ///
    /// Outputs are handed over in order, so one slow call holds back
    /// everything behind it. Without this the calls behind it would finish
    /// and their connections sit idle until it did.
    async fn turn(&mut self, depth: usize, more: bool) -> Turn<T> {
        poll_fn(|cx| {
            self.poll_all(cx);
            if let Some(output) = self.slots.front_mut().and_then(|slot| slot.output.take()) {
                // The slot is spent: its future finished and its output was taken.
                drop(self.slots.pop_front());
                return Poll::Ready(Turn::Output(output));
            }
            if self.slots.is_empty() {
                Poll::Ready(Turn::Empty)
            } else if more && self.has_room(depth) {
                Poll::Ready(Turn::Room)
            } else {
                Poll::Pending
            }
        })
        .await
    }

    pub(crate) fn push(&mut self, future: impl Future<Output = T> + Send + 'a) {
        self.slots.push_back(Slot { future: Some(Box::pin(future)), output: None });
    }

    /// Poll every unfinished future once, keeping what finishes.
    fn poll_all(&mut self, cx: &mut Context<'_>) {
        for slot in &mut self.slots {
            if let Some(future) = slot.future.as_mut()
                && let Poll::Ready(output) = future.as_mut().poll(cx)
            {
                slot.output = Some(output);
                slot.future = None;
            }
        }
    }

    /// Run `work` to its end, keeping the calls in flight moving meanwhile:
    /// a call left unpolled would run into its deadline with the reply
    /// sitting unread.
    async fn alongside<R>(&mut self, work: impl Future<Output = R>) -> R {
        let mut work = std::pin::pin!(work);
        poll_fn(|cx| {
            self.poll_all(cx);
            work.as_mut().poll(cx)
        })
        .await
    }

    /// The oldest future's output, once it is ready; `None` when empty.
    pub(crate) async fn next(&mut self) -> Option<T> {
        poll_fn(|cx| {
            self.poll_all(cx);
            if let Some(output) = self.slots.front_mut().and_then(|slot| slot.output.take()) {
                // The slot is spent: its future finished and its output was taken.
                drop(self.slots.pop_front());
                return Poll::Ready(Some(output));
            }
            if self.slots.is_empty() { Poll::Ready(None) } else { Poll::Pending }
        })
        .await
    }

    /// Let everything still in flight finish, discarding the results.
    ///
    /// Dropping a call mid-flight would make the pool discard its connection
    /// (the stream is out of step), so an early exit waits instead.
    async fn drain(&mut self) {
        while self.next().await.is_some() {}
    }
}

/// Read `fh` from the start, sending each piece of data to `out` in file
/// order. Returns the number of bytes read.
///
/// The data goes through a channel so the consumer -- hashing and writing a
/// local file, both slower than the network on a modest CPU -- runs on its
/// own thread while the next READs are in flight, instead of in series with
/// them. A full channel holds the transfer back.
///
/// `size_hint` is the file size from GETATTR. Reads are issued up to it in
/// parallel, then one past it if the server has not yet said end-of-file, so
/// a file that grew is still read to its end. A short reply mid-file is legal
/// (RFC 1813 sec. 3.3.6): the missing bytes are read again before anything
/// after them is passed on.
///
/// `limit` stops a server that never says end-of-file: the transfer fails
/// once more than `limit` bytes have arrived. See [`stream_limit`].
pub(crate) async fn download<O: ShellOps>(ops: &O, fh: &ShellHandle, size_hint: u64, limit: u64, out: &Sender<Vec<u8>>, progress: Option<&ProgressBar>, budget: &Budget) -> anyhow::Result<u64> {
    let chunk = ops.io_sizes(fh).await.read;
    // The first READ goes alone: if the caller's identity is refused, the
    // credential ladder runs once and caches the identity that works, instead
    // of every parallel read walking it at the same time.
    let first = limited(budget, ops.read_at(fh, 0, chunk)).await?;
    download_rest(ops, fh, chunk, first, size_hint, limit, out, progress, budget).await
}

/// [`download`] from its first reply on: `first` is what a READ of `chunk`
/// bytes at offset 0 returned.
///
/// For a caller that has to look at the start of a file before deciding to
/// read the rest.
pub(crate) async fn download_rest<O: ShellOps>(ops: &O, fh: &ShellHandle, chunk: u32, first: ReadReply, size_hint: u64, limit: u64, out: &Sender<Vec<u8>>, progress: Option<&ProgressBar>, budget: &Budget) -> anyhow::Result<u64> {
    let depth = transfer_depth(ops, chunk);
    tracing::debug!(chunk, size_hint, depth, "download");
    let mut delivered = 0u64;
    let mut done = accept(ops, fh, 0, chunk, first, &mut delivered, out, budget).await?;
    report(progress, delivered);

    let mut window = Window::new();
    let mut next = delivered;
    while !done {
        let horizon = size_hint.max(delivered.saturating_add(u64::from(chunk)));
        while window.has_room(depth) && next < horizon {
            let offset = next;
            window.push(async move { (offset, limited(budget, ops.read_at(fh, offset, chunk)).await) });
            next = next.saturating_add(u64::from(chunk));
        }
        let (offset, reply) = match window.turn(depth, next < horizon).await {
            Turn::Output(output) => output,
            Turn::Room => continue,
            Turn::Empty => break,
        };
        let outcome = match reply {
            Ok(reply) => accept(ops, fh, offset, chunk, reply, &mut delivered, out, budget).await,
            Err(e) => Err(e),
        };
        done = match outcome {
            Ok(done) => done,
            Err(e) => {
                window.drain().await;
                return Err(e);
            },
        };
        report(progress, delivered);
        if delivered > limit {
            window.drain().await;
            anyhow::bail!("download aborted at {delivered} bytes: over the {limit}-byte limit for a file whose attributes said {size_hint} bytes (the server kept sending data without end-of-file)");
        }
    }
    window.drain().await;
    Ok(delivered)
}

/// How far a streamed download may run before it is treated as a server that
/// never says end-of-file: the size GETATTR reported plus [`READ_ALL_MAX`], so
/// a large file streams to disk whole and one that grows during the transfer
/// still finishes.
pub(crate) const fn stream_limit(size_hint: u64) -> u64 {
    size_hint.saturating_add(READ_ALL_MAX)
}

/// Read all of `fh` into memory with [`download`], capped at [`READ_ALL_MAX`].
///
/// `size_hint` comes from the server, so it only seeds the buffer's capacity
/// up to a bound; the buffer grows with the data actually received.
pub(crate) async fn read_whole<O: ShellOps>(ops: &O, fh: &ShellHandle, size_hint: u64) -> anyhow::Result<Vec<u8>> {
    const PREALLOC_LIMIT: u64 = 16 * 1024 * 1024;
    let budget = single_file_budget();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(SINK_QUEUE);
    let fetch = async move {
        let fetched = download(ops, fh, size_hint, READ_ALL_MAX, &tx, None, &budget).await;
        // Closing the channel ends the collector below.
        drop(tx);
        fetched
    };
    let collect = async move {
        let mut buf = Vec::with_capacity(usize::try_from(size_hint.min(PREALLOC_LIMIT)).unwrap_or(0));
        while let Some(data) = rx.recv().await {
            buf.extend_from_slice(&data);
        }
        buf
    };
    let (fetched, buf) = tokio::join!(fetch, collect);
    let _ = fetched?;
    Ok(buf)
}

/// Pass on one READ reply for the `chunk` bytes at `offset`, first reading
/// whatever part of that range a short reply left out. Returns whether the
/// end of the file has been reached.
async fn accept<O: ShellOps>(ops: &O, fh: &ShellHandle, offset: u64, chunk: u32, mut reply: ReadReply, delivered: &mut u64, out: &Sender<Vec<u8>>, budget: &Budget) -> anyhow::Result<bool> {
    let end = offset.saturating_add(u64::from(chunk));
    loop {
        let len = reply.data.len();
        if len > 0 {
            out.send(reply.data).await.map_err(|_| anyhow::anyhow!("download destination closed"))?;
        }
        *delivered = delivered.saturating_add(len as u64);
        // An empty reply without the flag is treated as the end too: there is
        // no offset to make progress from.
        if reply.eof || len == 0 {
            return Ok(true);
        }
        if *delivered >= end {
            return Ok(false);
        }
        let missing = u32::try_from(end - *delivered).unwrap_or(chunk);
        reply = limited(budget, ops.read_at(fh, *delivered, missing)).await?;
    }
}

fn report(progress: Option<&ProgressBar>, position: u64) {
    if let Some(pb) = progress {
        pb.set_position(position);
    }
}

/// Where an upload's bytes come from.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Upload<'d> {
    /// Bytes already in memory.
    Bytes(&'d [u8]),
    /// A local file, `len` bytes long when it was last looked at, read as it
    /// is sent: memory does not grow with the file.
    File { path: &'d Path, len: u64 },
}

impl<'d> Upload<'d> {
    const fn len(&self) -> u64 {
        match self {
            Self::Bytes(data) => data.len() as u64,
            Self::File { len, .. } => *len,
        }
    }

    /// One pass over the bytes, in pieces of `chunk`.
    fn pieces(&self, chunk: usize) -> anyhow::Result<Pieces<'d>> {
        match *self {
            Self::Bytes(data) => Ok(Pieces::Memory(data)),
            Self::File { path, len } => {
                let mut file = std::fs::File::open(path).map_err(|e| anyhow::anyhow!("open {}: {e}", path.display()))?;
                if len <= chunk as u64 {
                    // One WRITE's worth, most files of a tree: read here,
                    // with no reader thread to wait for.
                    let mut data = Vec::new();
                    let _ = file.read_to_end(&mut data).map_err(|e| anyhow::anyhow!("read {}: {e}", path.display()))?;
                    return Ok(Pieces::Whole(Some(data)));
                }
                // Read on a blocking thread so the disk overlaps the WRITEs
                // in flight; a full channel holds the reader back.
                let (tx, rx) = tokio::sync::mpsc::channel(SINK_QUEUE);
                drop(tokio::task::spawn_blocking(move || read_pieces(file, chunk, &tx)));
                Ok(Pieces::Reader(rx))
            },
        }
    }
}

/// Read `file` to its end in pieces of `chunk`, sending each to `tx`.
fn read_pieces(file: std::fs::File, chunk: usize, tx: &Sender<std::io::Result<Vec<u8>>>) {
    let mut file = file;
    loop {
        let mut piece = Vec::with_capacity(chunk);
        let sent = match (&mut file).take(chunk as u64).read_to_end(&mut piece) {
            Ok(0) => return,
            Ok(_) => tx.blocking_send(Ok(piece)),
            Err(e) => {
                drop(tx.blocking_send(Err(e)));
                return;
            },
        };
        // The upload has ended early: nothing is waiting for the rest.
        if sent.is_err() {
            return;
        }
    }
}

/// One pass over an upload's bytes.
enum Pieces<'d> {
    /// What is left of bytes in memory.
    Memory(&'d [u8]),
    /// A small file read in one go, until it has been handed over.
    Whole(Option<Vec<u8>>),
    /// A file being read by a thread.
    Reader(Receiver<std::io::Result<Vec<u8>>>),
}

impl<'d> Pieces<'d> {
    /// The next piece, at most `chunk` bytes; `None` at the end.
    async fn next(&mut self, chunk: usize) -> anyhow::Result<Option<Cow<'d, [u8]>>> {
        match self {
            Self::Memory(data) => {
                if data.is_empty() {
                    return Ok(None);
                }
                let (piece, rest) = data.split_at_checked(chunk).unwrap_or((data, &[]));
                *data = rest;
                Ok(Some(Cow::Borrowed(piece)))
            },
            Self::Whole(data) => {
                let Some(mut piece) = data.take().filter(|data| !data.is_empty()) else { return Ok(None) };
                // The file may have grown since its size was read: what is
                // past one WRITE's worth goes out in the next piece.
                if piece.len() > chunk {
                    *data = Some(piece.split_off(chunk));
                }
                Ok(Some(Cow::Owned(piece)))
            },
            Self::Reader(rx) => match rx.recv().await {
                Some(Ok(piece)) => Ok(Some(Cow::Owned(piece))),
                Some(Err(e)) => Err(anyhow::anyhow!("read: {e}")),
                None => Ok(None),
            },
        }
    }
}

/// Write `what` to `fh` starting at `start_offset`. Returns the bytes
/// written.
///
/// Writes go out `UNSTABLE`, several at once, then one COMMIT makes them
/// durable; data that fits in a single WRITE is written durably instead.
/// Each WRITE and the COMMIT return the server's write verifier; if they do
/// not all match, the server restarted in between and may have lost cached
/// data, so everything is written again durably. Versions without unstable
/// writes (NFSv2) write durably from the start.
pub(crate) async fn upload<O: ShellOps>(ops: &O, fh: &ShellHandle, what: Upload<'_>, start_offset: u64, progress: Option<&ProgressBar>, budget: &Budget) -> anyhow::Result<u64> {
    let chunk = usize::try_from(ops.io_sizes(fh).await.write).unwrap_or(usize::MAX).max(1);
    tracing::debug!(chunk, len = what.len(), depth = transfer_depth(ops, u32::try_from(chunk).unwrap_or(u32::MAX)), "upload");
    // One WRITE's worth goes out durably: FILE_SYNC costs the server one
    // sync either way, and skips the COMMIT round trip an unstable write
    // would need -- which, across a tree of small files, is one round trip
    // per file.
    let stability = if what.len() <= chunk as u64 { Stability::Stable } else { Stability::Unstable };
    let mut pieces = what.pieces(chunk)?;
    let (verifiers, sent) = write_all(ops, fh, &mut pieces, start_offset, chunk, stability, progress, budget).await?;
    if let Some(written) = verifiers {
        let committed = ops.write_verifier(fh).await?;
        if !written.matches(committed) {
            tracing::warn!("write verifier changed during upload (server restart); rewriting durably");
            let mut again = what.pieces(chunk)?;
            let _ = write_all(ops, fh, &mut again, start_offset, chunk, Stability::Stable, progress, budget).await?;
        }
    }
    Ok(sent)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stability {
    /// `write_unstable`, to be followed by a COMMIT.
    Unstable,
    /// `write_chunk`: durable when the reply arrives.
    Stable,
}

/// The write verifiers seen across a transfer's unstable writes.
#[derive(Debug, Clone, Copy)]
struct Verifiers {
    first: [u8; 8],
    consistent: bool,
}

impl Verifiers {
    /// Whether the COMMIT verifier vouches for every unstable write.
    fn matches(self, committed: Option<[u8; 8]>) -> bool {
        self.consistent && committed == Some(self.first)
    }
}

/// Write every piece of `pieces` with up to [`transfer_depth`] WRITEs in
/// flight. Returns the verifiers of the writes the server left unstable, or
/// `None` when every byte is already durable, and the bytes written.
async fn write_all<O: ShellOps>(ops: &O, fh: &ShellHandle, pieces: &mut Pieces<'_>, start_offset: u64, chunk: usize, stability: Stability, progress: Option<&ProgressBar>, budget: &Budget) -> anyhow::Result<(Option<Verifiers>, u64)> {
    let mut verifiers: Option<Verifiers> = None;
    let mut record = |reply: &WriteReply| {
        if reply.stable {
            return;
        }
        let verifier = reply.verifier.unwrap_or_default();
        match verifiers.as_mut() {
            None => verifiers = Some(Verifiers { first: verifier, consistent: true }),
            Some(v) => v.consistent &= v.first == verifier,
        }
    };

    let depth = transfer_depth(ops, u32::try_from(chunk).unwrap_or(u32::MAX));
    let mut window = Window::new();
    let mut issued = 0u64;
    let mut more = true;
    loop {
        while more && window.has_room(depth) {
            // The next piece may have to come off a disk: the WRITEs in
            // flight are kept moving while it does.
            match window.alongside(pieces.next(chunk)).await {
                Ok(Some(piece)) => {
                    let offset = start_offset.saturating_add(issued);
                    issued = issued.saturating_add(piece.len() as u64);
                    window.push(async move {
                        let reply = limited(budget, write_one(ops, fh, offset, &piece, stability)).await;
                        (offset, piece, reply)
                    });
                },
                Ok(None) => more = false,
                Err(e) => {
                    window.drain().await;
                    return Err(e);
                },
            }
        }
        let (offset, piece, reply) = match window.turn(depth, more).await {
            Turn::Output(output) => output,
            Turn::Room => continue,
            Turn::Empty => break,
        };
        let outcome = match reply {
            Ok(reply) => {
                record(&reply);
                finish_short_write(ops, fh, &piece, offset, &reply, stability, &mut record, budget).await
            },
            Err(e) => Err(e),
        };
        if let Err(e) = outcome {
            window.drain().await;
            return Err(e);
        }
        report(progress, offset.saturating_sub(start_offset).saturating_add(piece.len() as u64));
    }
    Ok((verifiers, issued))
}

async fn write_one<O: ShellOps>(ops: &O, fh: &ShellHandle, offset: u64, piece: &[u8], stability: Stability) -> anyhow::Result<WriteReply> {
    match stability {
        Stability::Unstable => ops.write_unstable(fh, offset, piece).await,
        Stability::Stable => Ok(WriteReply { count: ops.write_chunk(fh, offset, piece).await?, stable: true, verifier: None }),
    }
}

/// After the WRITE of `piece` at `offset` returned `reply`, write whatever
/// tail of the piece it did not accept. A short write is legal (RFC 1813
/// sec. 3.3.7); a write that accepts nothing is an error, since retrying it
/// would loop forever.
async fn finish_short_write<O: ShellOps>(ops: &O, fh: &ShellHandle, piece: &[u8], offset: u64, reply: &WriteReply, stability: Stability, record: &mut impl FnMut(&WriteReply), budget: &Budget) -> anyhow::Result<()> {
    let mut pos = 0usize;
    let mut accepted = usize::try_from(reply.count).unwrap_or(usize::MAX).min(piece.len());
    loop {
        if accepted == 0 {
            anyhow::bail!("WRITE at {}: server acknowledged 0 bytes (no progress)", offset.saturating_add(pos as u64));
        }
        pos = pos.saturating_add(accepted);
        let Some(rest) = piece.get(pos..).filter(|rest| !rest.is_empty()) else { return Ok(()) };
        let retry = limited(budget, write_one(ops, fh, offset.saturating_add(pos as u64), rest, stability)).await?;
        record(&retry);
        accepted = usize::try_from(retry.count).unwrap_or(usize::MAX).min(rest.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shell::ops::{IoSizes, ShellDeviceType, ShellEntry, ShellFileInfo};
    #[cfg(target_os = "linux")]
    use crate::shell::ops::{ShellFsStat, ShellSetAttr};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// How the fake server behaves.
    #[derive(Debug, Clone, Copy)]
    struct Behaviour {
        /// Delay of every READ and WRITE, so concurrent calls overlap.
        latency: Duration,
        sizes: IoSizes,
        /// Most bytes one READ returns or one WRITE accepts: smaller than the
        /// transfer size simulates short replies.
        max_reply: usize,
        /// Whether READ reports end-of-file (NFSv3/v4 do; a missing flag is
        /// the fallback path).
        eof_flag: bool,
        /// Whether unstable writes exist (NFSv3/v4) or not (NFSv2).
        unstable: bool,
        /// Whether the server "restarts" before the first COMMIT, losing what
        /// was written unstably and changing its write verifier.
        restart_before_commit: bool,
        /// Whether a delay between calls is configured.
        paced: bool,
        /// The fastest reply seen from the server, when one has been.
        round_trip: Option<Duration>,
        /// The offset of a READ that takes fifty times as long as the rest.
        slow_read_at: Option<u64>,
    }

    impl Behaviour {
        const fn nfs3() -> Self {
            Self { latency: Duration::from_millis(2), sizes: IoSizes { read: 65_536, write: 65_536 }, max_reply: usize::MAX, eof_flag: true, unstable: true, restart_before_commit: false, paced: false, round_trip: None, slow_read_at: None }
        }

        /// NFSv2: 8 KiB transfers, no unstable writes.
        const fn nfs2() -> Self {
            Self { sizes: IoSizes { read: 8192, write: 8192 }, unstable: false, ..Self::nfs3() }
        }
    }

    /// An in-memory file behind the `ShellOps` calls a transfer makes.
    struct FakeOps {
        behaviour: Behaviour,
        file: Mutex<Vec<u8>>,
        verifier: Mutex<[u8; 8]>,
        restarted: AtomicBool,
        in_flight: AtomicUsize,
        peak: AtomicUsize,
        commits: AtomicUsize,
        stable_writes: AtomicUsize,
        /// Whether the slow READ is in flight, and how many others have
        /// been answered while it was.
        slow_running: AtomicBool,
        answered_meanwhile: AtomicUsize,
        observed: crate::shell::ops::ObservedIdentities,
    }

    /// Counts a call as in flight for as long as it lives.
    struct InFlight<'a>(&'a FakeOps);

    impl Drop for InFlight<'_> {
        fn drop(&mut self) {
            let _ = self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl FakeOps {
        fn new(behaviour: Behaviour, contents: Vec<u8>) -> Self {
            Self {
                behaviour,
                file: Mutex::new(contents),
                verifier: Mutex::new([1; 8]),
                restarted: AtomicBool::new(false),
                in_flight: AtomicUsize::new(0),
                peak: AtomicUsize::new(0),
                commits: AtomicUsize::new(0),
                stable_writes: AtomicUsize::new(0),
                slow_running: AtomicBool::new(false),
                answered_meanwhile: AtomicUsize::new(0),
                observed: crate::shell::ops::ObservedIdentities::default(),
            }
        }

        async fn call(&self) -> InFlight<'_> {
            let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            let _ = self.peak.fetch_max(now, Ordering::SeqCst);
            let guard = InFlight(self);
            tokio::time::sleep(self.behaviour.latency).await;
            guard
        }

        fn store(&self, offset: u64, data: &[u8]) -> u32 {
            let accepted = &data[..data.len().min(self.behaviour.max_reply)];
            let mut file = self.file.lock().unwrap();
            let start = usize::try_from(offset).unwrap();
            if file.len() < start + accepted.len() {
                file.resize(start + accepted.len(), 0);
            }
            file[start..start + accepted.len()].copy_from_slice(accepted);
            u32::try_from(accepted.len()).unwrap()
        }

        fn contents(&self) -> Vec<u8> {
            self.file.lock().unwrap().clone()
        }
    }

    struct NoCompleter;

    impl crate::shell::complete::RemoteCompleter for NoCompleter {
        fn list_dir_entries(&self, _handle: &[u8]) -> Vec<Vec<u8>> {
            Vec::new()
        }

        fn resolve_path(&self, _start: &[u8], _components: &[Vec<u8>]) -> Option<Vec<u8>> {
            None
        }
    }

    impl ShellOps for FakeOps {
        async fn read_at(&self, _fh: &ShellHandle, offset: u64, count: u32) -> anyhow::Result<ReadReply> {
            let slow = self.behaviour.slow_read_at == Some(offset);
            if slow {
                self.slow_running.store(true, Ordering::SeqCst);
            }
            let _call = self.call().await;
            if slow {
                tokio::time::sleep(self.behaviour.latency * 50).await;
                self.slow_running.store(false, Ordering::SeqCst);
            } else if self.slow_running.load(Ordering::SeqCst) {
                let _ = self.answered_meanwhile.fetch_add(1, Ordering::SeqCst);
            }
            let file = self.file.lock().unwrap();
            let start = usize::try_from(offset).unwrap().min(file.len());
            let end = start.saturating_add((count as usize).min(self.behaviour.max_reply)).min(file.len());
            let eof = self.behaviour.eof_flag && end == file.len();
            Ok(ReadReply { data: file[start..end].to_vec(), eof })
        }

        async fn write_chunk(&self, _fh: &ShellHandle, offset: u64, data: &[u8]) -> anyhow::Result<u32> {
            let _call = self.call().await;
            let _ = self.stable_writes.fetch_add(1, Ordering::SeqCst);
            Ok(self.store(offset, data))
        }

        async fn write_unstable(&self, fh: &ShellHandle, offset: u64, data: &[u8]) -> anyhow::Result<WriteReply> {
            if !self.behaviour.unstable {
                return Ok(WriteReply { count: self.write_chunk(fh, offset, data).await?, stable: true, verifier: None });
            }
            let _call = self.call().await;
            let count = self.store(offset, data);
            Ok(WriteReply { count, stable: false, verifier: Some(*self.verifier.lock().unwrap()) })
        }

        fn write_verifier(&self, _fh: &ShellHandle) -> impl Future<Output = anyhow::Result<Option<[u8; 8]>>> {
            if !self.behaviour.unstable {
                return std::future::ready(Ok(None));
            }
            let _ = self.commits.fetch_add(1, Ordering::SeqCst);
            if self.behaviour.restart_before_commit && !self.restarted.swap(true, Ordering::SeqCst) {
                // The restart loses the unstable data and changes the verifier.
                self.file.lock().unwrap().fill(0);
                *self.verifier.lock().unwrap() = [2; 8];
            }
            std::future::ready(Ok(Some(*self.verifier.lock().unwrap())))
        }

        fn io_sizes(&self, _fh: &ShellHandle) -> impl Future<Output = IoSizes> {
            std::future::ready(self.behaviour.sizes)
        }

        fn paced(&self) -> bool {
            self.behaviour.paced
        }

        fn round_trip(&self) -> Option<Duration> {
            self.behaviour.round_trip
        }

        fn lookup(&self, _dir: &ShellHandle, _name: &[u8]) -> impl Future<Output = anyhow::Result<(ShellHandle, ShellFileInfo)>> {
            std::future::ready(Err(anyhow::anyhow!("not used by transfers")))
        }

        fn lookup_path(&self, _start: &ShellHandle, _components: &[Vec<u8>]) -> impl Future<Output = anyhow::Result<(ShellHandle, ShellFileInfo)>> {
            std::future::ready(Err(anyhow::anyhow!("not used by transfers")))
        }

        fn getattr(&self, _fh: &ShellHandle) -> impl Future<Output = anyhow::Result<ShellFileInfo>> {
            std::future::ready(Err(anyhow::anyhow!("not used by transfers")))
        }

        fn list_dir(&self, _dir: &ShellHandle) -> impl Future<Output = anyhow::Result<Vec<ShellEntry>>> {
            std::future::ready(Err(anyhow::anyhow!("not used by transfers")))
        }

        fn create_file(&self, _dir: &ShellHandle, _name: &[u8], _mode: u32) -> impl Future<Output = anyhow::Result<ShellHandle>> {
            std::future::ready(Err(anyhow::anyhow!("not used by transfers")))
        }

        fn mkdir(&self, _dir: &ShellHandle, _name: &[u8], _mode: u32) -> impl Future<Output = anyhow::Result<ShellHandle>> {
            std::future::ready(Err(anyhow::anyhow!("not used by transfers")))
        }

        fn remove(&self, _dir: &ShellHandle, _name: &[u8]) -> impl Future<Output = anyhow::Result<()>> {
            std::future::ready(Err(anyhow::anyhow!("not used by transfers")))
        }

        fn rmdir(&self, _dir: &ShellHandle, _name: &[u8]) -> impl Future<Output = anyhow::Result<()>> {
            std::future::ready(Err(anyhow::anyhow!("not used by transfers")))
        }

        fn rename(&self, _from_dir: &ShellHandle, _from: &[u8], _to_dir: &ShellHandle, _to: &[u8]) -> impl Future<Output = anyhow::Result<()>> {
            std::future::ready(Err(anyhow::anyhow!("not used by transfers")))
        }

        fn symlink(&self, _dir: &ShellHandle, _name: &[u8], _target: &[u8]) -> impl Future<Output = anyhow::Result<()>> {
            std::future::ready(Err(anyhow::anyhow!("not used by transfers")))
        }

        fn hard_link(&self, _fh: &ShellHandle, _dir: &ShellHandle, _name: &[u8]) -> impl Future<Output = anyhow::Result<()>> {
            std::future::ready(Err(anyhow::anyhow!("not used by transfers")))
        }

        fn mknod(&self, _dir: &ShellHandle, _name: &[u8], _dev_type: ShellDeviceType, _major: u32, _minor: u32, _mode: u32) -> impl Future<Output = anyhow::Result<ShellHandle>> {
            std::future::ready(Err(anyhow::anyhow!("not used by transfers")))
        }

        fn readlink(&self, _fh: &ShellHandle) -> impl Future<Output = anyhow::Result<Vec<u8>>> {
            std::future::ready(Err(anyhow::anyhow!("not used by transfers")))
        }

        fn set_mode(&self, _fh: &ShellHandle, _mode: u32) -> impl Future<Output = anyhow::Result<()>> {
            std::future::ready(Err(anyhow::anyhow!("not used by transfers")))
        }

        fn set_owner(&self, _fh: &ShellHandle, _uid: Option<u32>, _gid: Option<u32>) -> impl Future<Output = anyhow::Result<()>> {
            std::future::ready(Err(anyhow::anyhow!("not used by transfers")))
        }

        fn uid(&self) -> u32 {
            0
        }

        fn gid(&self) -> u32 {
            0
        }

        fn machinename(&self) -> &'static str {
            "test"
        }

        fn identity(&self) -> crate::shell::ops::Identity {
            crate::shell::ops::Identity::new(0, 0, &[])
        }

        fn observed(&self) -> &crate::shell::ops::ObservedIdentities {
            &self.observed
        }

        fn change_identity(&mut self, _uid: u32, _gid: u32, _hostname: &str) -> anyhow::Result<()> {
            Ok(())
        }

        fn version_name(&self) -> &'static str {
            "fake"
        }

        fn supports_mknod(&self) -> bool {
            false
        }

        fn supports_identity_change(&self) -> bool {
            false
        }

        fn commands(&self) -> &'static [&'static str] {
            &[]
        }

        fn make_completer(&self) -> Box<dyn crate::shell::complete::RemoteCompleter> {
            Box::new(NoCompleter)
        }

        #[cfg(target_os = "linux")]
        fn setattr(&self, _fh: &ShellHandle, _attrs: ShellSetAttr) -> impl Future<Output = anyhow::Result<ShellFileInfo>> {
            std::future::ready(Err(anyhow::anyhow!("not used by transfers")))
        }

        #[cfg(target_os = "linux")]
        fn statfs(&self, _fh: &ShellHandle) -> impl Future<Output = anyhow::Result<ShellFsStat>> {
            std::future::ready(Err(anyhow::anyhow!("not used by transfers")))
        }

        #[cfg(target_os = "linux")]
        fn with_credential(&self, _id: &crate::shell::ops::Identity, _hostname: &str) -> Self {
            Self::new(self.behaviour, self.contents())
        }
    }

    /// Bytes that differ at every offset, so a misplaced chunk shows up.
    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| u8::try_from((i * 31 + i / 251) % 256).unwrap()).collect()
    }

    fn fh() -> ShellHandle {
        ShellHandle(vec![1, 2, 3])
    }

    async fn fetch(ops: &FakeOps, size_hint: u64) -> Vec<u8> {
        read_whole(ops, &fh(), size_hint).await.expect("download")
    }

    #[tokio::test]
    async fn download_reassembles_in_order_with_reads_in_flight() {
        let want = pattern(1_048_576 + 12_345);
        let ops = FakeOps::new(Behaviour::nfs3(), want.clone());
        assert_eq!(fetch(&ops, want.len() as u64).await, want);
        assert_eq!(ops.peak.load(Ordering::SeqCst), MAX_PIPELINE_DEPTH, "reads must overlap");
    }

    #[tokio::test]
    async fn download_refills_short_reads() {
        let want = pattern(300_000);
        let ops = FakeOps::new(Behaviour { max_reply: 20_000, ..Behaviour::nfs3() }, want.clone());
        assert_eq!(fetch(&ops, want.len() as u64).await, want);
    }

    #[tokio::test]
    async fn download_without_eof_flag_stops_on_empty_reply() {
        let want = pattern(200_000);
        let ops = FakeOps::new(Behaviour { eof_flag: false, ..Behaviour::nfs3() }, want.clone());
        assert_eq!(fetch(&ops, want.len() as u64).await, want);
    }

    /// A size hint that is too small (the file grew, or GETATTR said 0) must
    /// not truncate the download.
    #[tokio::test]
    async fn download_reads_past_a_stale_size_hint() {
        let want = pattern(500_000);
        let ops = FakeOps::new(Behaviour::nfs3(), want.clone());
        assert_eq!(fetch(&ops, 0).await, want);
        let ops = FakeOps::new(Behaviour::nfs3(), want.clone());
        assert_eq!(fetch(&ops, 100_000).await, want);
    }

    /// Data is handed over in file order, so one slow READ holds back all
    /// that was read after it. The connections behind it are not left idle
    /// meanwhile: as their READs are answered new ones start, until twice
    /// the depth is being held.
    #[tokio::test]
    async fn reads_go_on_behind_a_slow_one() {
        let want = pattern(65_536 * 80);
        // The second READ, the oldest of the first full window.
        let ops = FakeOps::new(Behaviour { slow_read_at: Some(65_536), ..Behaviour::nfs3() }, want.clone());
        assert_eq!(fetch(&ops, want.len() as u64).await, want);
        assert_eq!(ops.peak.load(Ordering::SeqCst), MAX_PIPELINE_DEPTH, "never more in flight than the depth");
        assert_eq!(ops.answered_meanwhile.load(Ordering::SeqCst), MAX_PIPELINE_DEPTH * HELD_PER_CALL - 1, "the window filled up behind the slow READ");
    }

    #[tokio::test]
    async fn download_of_empty_file() {
        let ops = FakeOps::new(Behaviour::nfs3(), Vec::new());
        assert!(fetch(&ops, 0).await.is_empty(), "{:?}", fetch(&ops, 0).await);
    }

    /// NFSv2's 8 KiB transfers get the deepest window.
    #[tokio::test]
    async fn nfs2_download_keeps_many_small_reads_in_flight() {
        let want = pattern(400_000);
        let ops = FakeOps::new(Behaviour::nfs2(), want.clone());
        assert_eq!(fetch(&ops, want.len() as u64).await, want);
        assert_eq!(ops.peak.load(Ordering::SeqCst), MAX_PIPELINE_DEPTH);
    }

    #[tokio::test]
    async fn upload_writes_unstably_then_commits_once() {
        // More chunks than the window holds, so the window fills.
        let data = pattern(2_097_153);
        let ops = FakeOps::new(Behaviour::nfs3(), Vec::new());
        assert_eq!(upload(&ops, &fh(), Upload::Bytes(&data), 0, None, &single_file_budget()).await.expect("upload"), data.len() as u64);
        assert_eq!(ops.contents(), data);
        assert_eq!(ops.commits.load(Ordering::SeqCst), 1);
        assert_eq!(ops.stable_writes.load(Ordering::SeqCst), 0, "no FILE_SYNC write when the verifiers agree");
        assert_eq!(ops.peak.load(Ordering::SeqCst), MAX_PIPELINE_DEPTH, "writes must overlap");
    }

    /// A verifier that changes between the writes and the COMMIT means the
    /// server restarted and dropped unstable data: everything is rewritten
    /// durably.
    #[tokio::test]
    async fn upload_rewrites_durably_when_the_server_restarts() {
        let data = pattern(300_000);
        let ops = FakeOps::new(Behaviour { restart_before_commit: true, ..Behaviour::nfs3() }, Vec::new());
        assert_eq!(upload(&ops, &fh(), Upload::Bytes(&data), 0, None, &single_file_budget()).await.expect("upload"), data.len() as u64);
        assert_eq!(ops.contents(), data, "the rewrite must restore what the restart lost");
        assert!(ops.stable_writes.load(Ordering::SeqCst) >= 300_000 / 65_536);
    }

    #[tokio::test]
    async fn upload_resends_after_short_writes() {
        let data = pattern(250_000);
        let ops = FakeOps::new(Behaviour { max_reply: 10_000, ..Behaviour::nfs3() }, Vec::new());
        assert_eq!(upload(&ops, &fh(), Upload::Bytes(&data), 0, None, &single_file_budget()).await.expect("upload"), data.len() as u64);
        assert_eq!(ops.contents(), data);
    }

    #[tokio::test]
    async fn upload_fails_when_a_write_makes_no_progress() {
        let ops = FakeOps::new(Behaviour { max_reply: 0, ..Behaviour::nfs3() }, Vec::new());
        let err = upload(&ops, &fh(), Upload::Bytes(&pattern(100_000)), 0, None, &single_file_budget()).await.expect_err("no progress");
        assert!(err.to_string().contains("acknowledged 0 bytes"), "{err}");
    }

    /// NFSv2 has no unstable writes: every write is durable, none is
    /// committed, and they still overlap.
    #[tokio::test]
    async fn nfs2_upload_writes_durably_without_commit() {
        let data = pattern(200_000);
        let ops = FakeOps::new(Behaviour::nfs2(), Vec::new());
        assert_eq!(upload(&ops, &fh(), Upload::Bytes(&data), 0, None, &single_file_budget()).await.expect("upload"), data.len() as u64);
        assert_eq!(ops.contents(), data);
        assert_eq!(ops.commits.load(Ordering::SeqCst), 0);
        assert_eq!(ops.peak.load(Ordering::SeqCst), MAX_PIPELINE_DEPTH);
    }

    /// One WRITE's worth of data is written durably, with no COMMIT.
    #[tokio::test]
    async fn small_upload_writes_durably_without_commit() {
        let data = pattern(65_536);
        let ops = FakeOps::new(Behaviour::nfs3(), Vec::new());
        assert_eq!(upload(&ops, &fh(), Upload::Bytes(&data), 0, None, &single_file_budget()).await.expect("upload"), data.len() as u64);
        assert_eq!(ops.contents(), data);
        assert_eq!(ops.commits.load(Ordering::SeqCst), 0);
        assert_eq!(ops.stable_writes.load(Ordering::SeqCst), 1);
    }

    /// A local file of `data`, removed when dropped.
    struct TempFile(std::path::PathBuf);

    impl TempFile {
        fn new(name: &str, data: &[u8]) -> Self {
            let path = std::env::temp_dir().join(format!("nfswolf-test-{}-{name}", std::process::id()));
            std::fs::write(&path, data).expect("write the local file");
            Self(path)
        }

        fn upload(&self) -> Upload<'_> {
            Upload::File { path: &self.0, len: std::fs::metadata(&self.0).expect("stat").len() }
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            drop(std::fs::remove_file(&self.0));
        }
    }

    #[tokio::test]
    async fn a_local_file_is_sent_as_it_is_read() {
        // Longer than the reader's queue and the window together, with a
        // last piece that is not a whole one.
        let data = pattern(65_536 * 40 + 123);
        let local = TempFile::new("large", &data);
        let ops = FakeOps::new(Behaviour::nfs3(), Vec::new());
        assert_eq!(upload(&ops, &fh(), local.upload(), 0, None, &single_file_budget()).await.expect("upload"), data.len() as u64);
        assert_eq!(ops.contents(), data);
        assert_eq!(ops.commits.load(Ordering::SeqCst), 1);
        assert_eq!(ops.peak.load(Ordering::SeqCst), MAX_PIPELINE_DEPTH, "writes must overlap");
    }

    /// The size of a local file is read before the file is: one that has
    /// grown in between still goes out in pieces the server takes.
    #[tokio::test]
    async fn a_local_file_that_grew_is_sent_in_pieces_of_the_write_size() {
        let data = pattern(200_000);
        let local = TempFile::new("grew", &data);
        let ops = FakeOps::new(Behaviour::nfs3(), Vec::new());
        // The size says one WRITE's worth; the file holds four.
        let stale = Upload::File { path: &local.0, len: 10 };
        assert_eq!(upload(&ops, &fh(), stale, 0, None, &single_file_budget()).await.expect("upload"), 200_000);
        assert_eq!(ops.contents(), data);
        assert_eq!(ops.stable_writes.load(Ordering::SeqCst), 4, "200,000 bytes in WRITEs of 65,536");
    }

    #[tokio::test]
    async fn a_small_local_file_goes_in_one_durable_write() {
        let data = pattern(9000);
        let local = TempFile::new("small", &data);
        let ops = FakeOps::new(Behaviour::nfs3(), Vec::new());
        assert_eq!(upload(&ops, &fh(), local.upload(), 0, None, &single_file_budget()).await.expect("upload"), 9000);
        assert_eq!(ops.contents(), data);
        assert_eq!((ops.stable_writes.load(Ordering::SeqCst), ops.commits.load(Ordering::SeqCst)), (1, 0));
    }

    #[tokio::test]
    async fn an_empty_local_file_sends_nothing() {
        let local = TempFile::new("empty", &[]);
        let ops = FakeOps::new(Behaviour::nfs3(), Vec::new());
        assert_eq!(upload(&ops, &fh(), local.upload(), 0, None, &single_file_budget()).await.expect("upload"), 0);
        assert_eq!(ops.peak.load(Ordering::SeqCst), 0, "no WRITE for no bytes");
    }

    #[tokio::test]
    async fn a_local_file_is_read_again_when_the_server_restarts() {
        let data = pattern(65_536 * 5 + 1);
        let local = TempFile::new("restart", &data);
        let ops = FakeOps::new(Behaviour { restart_before_commit: true, ..Behaviour::nfs3() }, Vec::new());
        assert_eq!(upload(&ops, &fh(), local.upload(), 0, None, &single_file_budget()).await.expect("upload"), data.len() as u64);
        assert_eq!(ops.contents(), data, "everything was written again after the restart");
    }

    #[tokio::test]
    async fn a_local_file_that_is_gone_fails_before_any_write() {
        let ops = FakeOps::new(Behaviour::nfs3(), Vec::new());
        let missing = std::env::temp_dir().join(format!("nfswolf-test-{}-missing", std::process::id()));
        let err = upload(&ops, &fh(), Upload::File { path: &missing, len: 1 << 20 }, 0, None, &single_file_budget()).await.expect_err("no file");
        assert!(err.to_string().contains("open"), "{err}");
        assert_eq!(ops.peak.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn with_a_delay_between_calls_one_call_is_in_flight() {
        let paced = Behaviour { paced: true, ..Behaviour::nfs3() };
        let want = pattern(65_536 * 6);
        let ops = FakeOps::new(paced, want.clone());
        assert_eq!(fetch(&ops, want.len() as u64).await, want);
        assert_eq!(ops.peak.load(Ordering::SeqCst), 1, "reads must not overlap");

        let ops = FakeOps::new(paced, Vec::new());
        let _ = upload(&ops, &fh(), Upload::Bytes(&want), 0, None, &single_file_budget()).await.expect("upload");
        assert_eq!(ops.contents(), want);
        assert_eq!(ops.peak.load(Ordering::SeqCst), 1, "writes must not overlap");
        assert_eq!(calls_in_flight(&ops), 1);
        assert_eq!(calls_in_flight(&FakeOps::new(Behaviour::nfs3(), Vec::new())), MAX_PIPELINE_DEPTH);
    }

    #[tokio::test]
    async fn a_far_server_gets_more_calls_in_flight() {
        let near = Behaviour { round_trip: Some(Duration::from_micros(300)), ..Behaviour::nfs3() };
        let far = Behaviour { round_trip: Some(Duration::from_millis(40)), ..Behaviour::nfs3() };
        assert_eq!(calls_in_flight(&FakeOps::new(near, Vec::new())), MAX_PIPELINE_DEPTH);
        assert_eq!(calls_in_flight(&FakeOps::new(far, Vec::new())), FAR_PIPELINE_DEPTH);
        // A configured delay still means one call at a time.
        assert_eq!(calls_in_flight(&FakeOps::new(Behaviour { paced: true, ..far }, Vec::new())), 1);
        // One file to a near server keeps about 4 MiB in flight; to a far
        // one, the far depth whatever the transfer size.
        let megabyte = IoSizes { read: 1 << 20, write: 1 << 20 };
        assert_eq!(transfer_depth(&FakeOps::new(Behaviour { sizes: megabyte, ..near }, Vec::new()), 1 << 20), MIN_PIPELINE_DEPTH);
        assert_eq!(transfer_depth(&FakeOps::new(Behaviour { sizes: megabyte, ..far }, Vec::new()), 1 << 20), FAR_PIPELINE_DEPTH);
        assert_eq!(transfer_depth(&FakeOps::new(Behaviour { paced: true, ..far }, Vec::new()), 1 << 20), 1);

        // More chunks than the window holds, so the window fills.
        let want = pattern(65_536 * 40);
        let ops = FakeOps::new(far, want.clone());
        assert_eq!(fetch(&ops, want.len() as u64).await, want);
        assert_eq!(ops.peak.load(Ordering::SeqCst), FAR_PIPELINE_DEPTH, "reads overlap to the far depth");
        let ops = FakeOps::new(far, Vec::new());
        let _ = upload(&ops, &fh(), Upload::Bytes(&want), 0, None, &single_file_budget()).await.expect("upload");
        assert_eq!(ops.contents(), want);
        assert_eq!(ops.peak.load(Ordering::SeqCst), FAR_PIPELINE_DEPTH, "writes overlap to the far depth");
    }

    #[tokio::test]
    async fn upload_at_an_offset_appends() {
        let ops = FakeOps::new(Behaviour::nfs3(), b"head".to_vec());
        let _ = upload(&ops, &fh(), Upload::Bytes(b"tail"), 4, None, &single_file_budget()).await.expect("upload");
        assert_eq!(ops.contents(), b"headtail");
    }

    /// Outputs come back in submission order even when later jobs finish
    /// first, and no more than `depth` jobs run at once.
    #[tokio::test]
    async fn run_concurrently_keeps_order_and_limit() {
        let in_flight = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let jobs = (0..10u64).map(|i| {
            let (in_flight, peak) = (&in_flight, &peak);
            async move {
                let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                let _ = peak.fetch_max(now, Ordering::SeqCst);
                // Later jobs finish first, so order must come from the window.
                tokio::time::sleep(Duration::from_millis(20 - i)).await;
                let _ = in_flight.fetch_sub(1, Ordering::SeqCst);
                i
            }
        });
        assert_eq!(run_concurrently(3, jobs).await, (0..10).collect::<Vec<_>>());
        assert_eq!(peak.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn download_stops_past_its_limit() {
        let want = pattern(500_000);
        let ops = FakeOps::new(Behaviour::nfs3(), want);
        let budget = single_file_budget();
        let (tx, mut rx) = tokio::sync::mpsc::channel(SINK_QUEUE);
        let drain = tokio::spawn(async move { while rx.recv().await.is_some() {} });
        let err = download(&ops, &fh(), 0, 100_000, &tx, None, &budget).await.expect_err("past the limit");
        drop(tx);
        drain.await.unwrap();
        assert!(err.to_string().contains("100000-byte limit"), "{err}");
        assert_eq!(stream_limit(1 << 40), (1 << 40) + READ_ALL_MAX);
    }

    /// A shared budget caps a transfer's calls below its own window depth.
    #[tokio::test]
    async fn budget_caps_calls_in_flight() {
        let want = pattern(1_048_576);
        let ops = FakeOps::new(Behaviour::nfs3(), want.clone());
        let budget = Semaphore::new(2);
        let (tx, mut rx) = tokio::sync::mpsc::channel(SINK_QUEUE);
        let fetch = async move {
            let fetched = download(&ops, &fh(), want.len() as u64, READ_ALL_MAX, &tx, None, &budget).await;
            drop(tx);
            (fetched, ops.peak.load(Ordering::SeqCst))
        };
        let collect = async move {
            let mut buf = Vec::new();
            while let Some(d) = rx.recv().await {
                buf.extend_from_slice(&d);
            }
            buf
        };
        let ((fetched, peak), got) = tokio::join!(fetch, collect);
        assert_eq!(fetched.expect("download"), 1_048_576);
        assert_eq!(got, pattern(1_048_576));
        assert_eq!(peak, 2);
    }

    #[test]
    fn depth_tracks_transfer_size() {
        assert_eq!(pipeline_depth(1_048_576), MIN_PIPELINE_DEPTH);
        assert_eq!(pipeline_depth(524_288), 8);
        assert_eq!(pipeline_depth(65_536), MAX_PIPELINE_DEPTH);
        assert_eq!(pipeline_depth(8192), MAX_PIPELINE_DEPTH);
        assert_eq!(pipeline_depth(0), MAX_PIPELINE_DEPTH);
    }

    #[test]
    fn server_sizes_are_clamped() {
        assert_eq!(IoSizes::from_server(Some(1_048_576), Some(524_288)), IoSizes { read: 1_048_576, write: 524_288 });
        assert_eq!(IoSizes::from_server(Some(64 << 20), None), IoSizes { read: crate::shell::ops::MAX_IO_SIZE, write: crate::shell::ops::CHUNK_SIZE });
        assert_eq!(IoSizes::from_server(Some(512), Some(0)), IoSizes::DEFAULT, "implausibly small sizes are ignored");
    }
}
