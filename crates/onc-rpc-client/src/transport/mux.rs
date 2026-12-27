//! An [`RpcTransport`] that carries many calls at once over one connection,
//! in both directions.
//!
//! [`DirectTransport`](super::direct::DirectTransport) sends a call and waits
//! for its reply before sending the next. That is all NFSv2 and NFSv3 need.
//! An NFSv4.1 session wants more of its connection:
//!
//! - **Several calls in flight.** A session has a table of slots so that
//!   many requests can be outstanding at once ([RFC 8881] sec. 2.10.6.1).
//!   Replies come back in whatever order the server finishes them, matched
//!   to their calls by transaction ID.
//! - **Calls from the server.** The backchannel delivers the server's
//!   callbacks down the client's own connection, at any moment, whether or
//!   not the client is waiting for anything.
//!
//! [`MuxTransport`] does both. It comes with a [`MuxDriver`], a future that
//! owns the connection: it reads every record, hands replies to the calls
//! waiting for them and calls to a [`CallbackService`], and writes
//! everything outbound. The transport is only a handle to it. Nothing here
//! spawns a task; the caller runs the driver wherever it runs things:
//!
//! ```no_run
//! # async fn demo(stream: tokio::net::TcpStream) {
//! use onc_rpc_client::transport::mux::MuxTransport;
//! use onc_rpc_client::transport::tokio::TokioIo;
//!
//! let (read, write) = stream.into_split();
//! let (transport, driver) = MuxTransport::new(TokioIo::new(read), TokioIo::new(write));
//! tokio::spawn(driver.run());
//! // `transport` is an RpcTransport; clone it freely.
//! # drop(transport);
//! # }
//! ```
//!
//! The reading and the writing never wait on each other, so a large request
//! going out cannot stall against a large reply coming in, and a call whose
//! future is dropped leaves the stream intact: its request was either queued
//! whole or not at all, and its reply, if one arrives, is discarded.
//!
//! [RFC 8881]: https://www.rfc-editor.org/rfc/rfc8881

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use ::tokio::sync::{mpsc, oneshot};
use onc_xdr::{Pack, Unpack};

use super::call::RpcTransport;
use super::io::{AsyncRead, AsyncWrite};
use crate::error::RpcError;
use crate::rpc::callback::{CallbackService, answer_call, is_call};
use crate::rpc::{RPC_VERSION_2, call_body, encode_call, msg_body, opaque_auth, parse_reply, read_record, rpc_msg};

/// Most answers to the peer's calls that may be waiting to be written.
///
/// Each call the peer sends costs it a few bytes and costs this side an
/// answer held in memory until the peer reads it. A peer that sends calls
/// and never reads could grow that queue without bound; past this many, the
/// connection is closed.
const MAX_QUEUED_CALLBACK_REPLIES: usize = 1024;

/// An outbound record, and whether it answers a call of the peer's.
struct Outbound {
    record: Vec<u8>,
    callback_reply: bool,
}

#[derive(Default)]
struct Pending {
    /// Calls waiting for their replies, by transaction ID.
    waiting: HashMap<u32, oneshot::Sender<Vec<u8>>>,
    /// Why the connection ended, once it has.
    closed: Option<String>,
}

struct Shared {
    outbound: mpsc::UnboundedSender<Outbound>,
    pending: Mutex<Pending>,
    next_xid: AtomicU32,
    credential: Mutex<(opaque_auth<'static>, opaque_auth<'static>)>,
    queued_callback_replies: AtomicUsize,
}

impl Shared {
    fn pending(&self) -> std::sync::MutexGuard<'_, Pending> {
        // The map is only ever inserted into or removed from under the
        // lock, so a panic elsewhere cannot leave it half-updated.
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn closed_error(reason: &str) -> RpcError {
        RpcError::Io(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, reason.to_owned()))
    }
}

/// A handle for making calls on a multiplexed connection.
///
/// Cheap to clone; every clone shares the connection. Calls made after the
/// [`MuxDriver`] has stopped, or cut short by its stopping, fail with an I/O
/// error that says why it stopped.
#[derive(Clone)]
pub struct MuxTransport {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for MuxTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MuxTransport").field("in_flight", &self.in_flight()).finish()
    }
}

/// The future that owns a multiplexed connection. Run it to completion,
/// usually on a task of its own; it ends when the connection does.
pub struct MuxDriver<R, W> {
    reader: R,
    writer: W,
    outbound: mpsc::UnboundedReceiver<Outbound>,
    shared: Arc<Shared>,
    callbacks: Option<Arc<dyn CallbackService>>,
}

impl<R, W> std::fmt::Debug for MuxDriver<R, W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MuxDriver").field("serves_callbacks", &self.callbacks.is_some()).finish_non_exhaustive()
    }
}

impl MuxTransport {
    /// A transport over the two halves of a connection, sending AUTH_NONE
    /// until [`set_credential`](Self::set_credential) says otherwise.
    ///
    /// Calls the peer sends are answered `PROG_UNAVAIL`; use
    /// [`with_callbacks`](Self::with_callbacks) to serve them.
    pub fn new<R, W>(reader: R, writer: W) -> (Self, MuxDriver<R, W>)
    where
        R: AsyncRead,
        W: AsyncWrite,
    {
        Self::build(reader, writer, None)
    }

    /// A transport that passes the peer's calls to `service`.
    pub fn with_callbacks<R, W>(reader: R, writer: W, service: Arc<dyn CallbackService>) -> (Self, MuxDriver<R, W>)
    where
        R: AsyncRead,
        W: AsyncWrite,
    {
        Self::build(reader, writer, Some(service))
    }

    fn build<R, W>(reader: R, writer: W, callbacks: Option<Arc<dyn CallbackService>>) -> (Self, MuxDriver<R, W>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared { outbound: tx, pending: Mutex::new(Pending::default()), next_xid: AtomicU32::new(fastrand::u32(..)), credential: Mutex::new((opaque_auth::default(), opaque_auth::default())), queued_callback_replies: AtomicUsize::new(0) });
        (Self { shared: Arc::clone(&shared) }, MuxDriver { reader, writer, outbound: rx, shared, callbacks })
    }

    /// Replace the credential and verifier sent with later calls.
    pub fn set_credential(&self, credential: opaque_auth<'static>, verifier: opaque_auth<'static>) {
        *self.shared.credential.lock().unwrap_or_else(PoisonError::into_inner) = (credential, verifier);
    }

    /// How many calls are waiting for replies.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.shared.pending().waiting.len()
    }

    /// Whether the connection has ended.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.shared.pending().closed.is_some()
    }

    async fn send<C, R>(&self, cred: &opaque_auth<'static>, verifier: &opaque_auth<'static>, prog: u32, vers: u32, procedure: u32, args: &C) -> Result<R, RpcError>
    where
        C: Pack + Send + Sync,
        R: Unpack,
    {
        let xid = self.shared.next_xid.fetch_add(1, Ordering::Relaxed);
        let msg = rpc_msg { xid, body: msg_body::CALL(call_body { rpcvers: RPC_VERSION_2, prog, vers, proc: procedure, cred: cred.borrow(), verf: verifier.borrow() }) };
        let record = encode_call(&msg, args)?;

        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.shared.pending();
            if let Some(reason) = &pending.closed {
                return Err(Shared::closed_error(reason));
            }
            // A transaction ID still in use after 2^32 calls would hand one
            // call's reply to another; refuse instead.
            if pending.waiting.contains_key(&xid) {
                return Err(RpcError::UnexpectedXid);
            }
            drop(pending.waiting.insert(xid, tx));
        }
        // From here on, leaving by any path -- a reply, an error, the caller
        // dropping this future -- forgets the transaction ID.
        let _forget = Forget { shared: &self.shared, xid };

        if self.shared.outbound.send(Outbound { record, callback_reply: false }).is_err() {
            return Err(self.why_closed());
        }
        match rx.await {
            Ok(reply) => parse_reply::<R>(reply, xid).map(|(value, _verf)| value),
            // The driver dropped the sender: the connection ended first.
            Err(_) => Err(self.why_closed()),
        }
    }

    fn why_closed(&self) -> RpcError {
        let pending = self.shared.pending();
        Shared::closed_error(pending.closed.as_deref().unwrap_or("the connection's driver is no longer running"))
    }
}

/// Removes a call's transaction ID from the waiting set when the call ends.
struct Forget<'a> {
    shared: &'a Shared,
    xid: u32,
}

impl Drop for Forget<'_> {
    fn drop(&mut self) {
        drop(self.shared.pending().waiting.remove(&self.xid));
    }
}

impl RpcTransport for MuxTransport {
    type Error = RpcError;

    async fn call<C, R>(&self, prog: u32, vers: u32, procedure: u32, args: &C) -> Result<R, RpcError>
    where
        C: Pack + Send + Sync,
        R: Unpack,
    {
        let (cred, verifier) = self.shared.credential.lock().unwrap_or_else(PoisonError::into_inner).clone();
        self.send(&cred, &verifier, prog, vers, procedure, args).await
    }

    async fn call_as<C, R>(&self, cred: opaque_auth<'static>, prog: u32, vers: u32, procedure: u32, args: &C) -> Result<R, RpcError>
    where
        C: Pack + Send + Sync,
        R: Unpack,
    {
        // Each call carries its own header, so a borrowed identity never
        // touches the transport's own: there is nothing to restore.
        let verifier = self.shared.credential.lock().unwrap_or_else(PoisonError::into_inner).1.clone();
        self.send(&cred, &verifier, prog, vers, procedure, args).await
    }
}

impl<R, W> MuxDriver<R, W>
where
    R: AsyncRead,
    W: AsyncWrite,
{
    /// Drive the connection until it ends, and say why it did.
    ///
    /// Every call waiting for a reply at that point fails with that reason,
    /// as does every call made afterwards.
    pub async fn run(self) -> RpcError {
        let Self { mut reader, mut writer, mut outbound, shared, callbacks } = self;

        let reading = async {
            loop {
                let record = match read_record(&mut reader).await {
                    Ok(record) => record,
                    Err(e) => return e,
                };
                if is_call(&record) {
                    let reply = match answer_call(&record, callbacks.as_deref()) {
                        Ok(reply) => reply,
                        Err(e) => return e,
                    };
                    if shared.queued_callback_replies.fetch_add(1, Ordering::Relaxed) >= MAX_QUEUED_CALLBACK_REPLIES {
                        return RpcError::Io(std::io::Error::other("the peer sends calls faster than it reads their answers"));
                    }
                    if shared.outbound.send(Outbound { record: reply, callback_reply: true }).is_err() {
                        return RpcError::Io(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
                    }
                } else if let Some(xid) = record.first_chunk::<4>().map(|b| u32::from_be_bytes(*b)) {
                    // A reply nobody is waiting for -- its call was dropped,
                    // or the peer made it up -- is discarded.
                    let waiter = shared.pending().waiting.remove(&xid);
                    if let Some(tx) = waiter {
                        // The caller may have gone in the meantime.
                        drop(tx.send(record));
                    }
                }
                // A record shorter than a transaction ID is noise; skip it.
            }
        };

        let writing = async {
            while let Some(Outbound { record, callback_reply }) = outbound.recv().await {
                if callback_reply {
                    let _was = shared.queued_callback_replies.fetch_sub(1, Ordering::Relaxed);
                }
                if let Err(e) = writer.async_write_all(&record).await {
                    return RpcError::Io(e);
                }
                if let Err(e) = writer.async_flush().await {
                    return RpcError::Io(e);
                }
            }
            // Every sender is gone: no transport handle is left to call with.
            RpcError::Io(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        };

        // Whichever half fails first ends the connection; the other is
        // dropped with it.
        let error = ::tokio::select! {
            e = reading => e,
            e = writing => e,
        };

        let mut pending = shared.pending();
        pending.closed = Some(error.to_string());
        // Dropping the senders wakes every waiting call with the reason.
        pending.waiting.clear();
        drop(pending);
        error
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::callback::{CallbackReply, IncomingCall};
    use crate::transport::tokio::TokioIo;
    use ::tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use onc_xdr::Void;

    type Half = TokioIo<::tokio::io::ReadHalf<DuplexStream>>;
    type WHalf = TokioIo<::tokio::io::WriteHalf<DuplexStream>>;

    /// A transport wired to an in-memory peer. Returns the transport, its
    /// driver, and the peer's end of the connection.
    fn pair(callbacks: Option<Arc<dyn CallbackService>>) -> (MuxTransport, MuxDriver<Half, WHalf>, DuplexStream) {
        let (ours, theirs) = ::tokio::io::duplex(1 << 16);
        let (r, w) = ::tokio::io::split(ours);
        let (transport, driver) = match callbacks {
            Some(s) => MuxTransport::with_callbacks(TokioIo::new(r), TokioIo::new(w), s),
            None => MuxTransport::new(TokioIo::new(r), TokioIo::new(w)),
        };
        (transport, driver, theirs)
    }

    /// Read one record from the peer's side: (xid, everything after it).
    async fn read_call(peer: &mut DuplexStream) -> (u32, Vec<u8>) {
        let mut mark = [0u8; 4];
        let _read = peer.read_exact(&mut mark).await.expect("record mark");
        let len = (u32::from_be_bytes(mark) & 0x7FFF_FFFF) as usize;
        let mut body = vec![0u8; len];
        let _read = peer.read_exact(&mut body).await.expect("record body");
        (u32::from_be_bytes(body[..4].try_into().expect("xid")), body[4..].to_vec())
    }

    /// An accepted, successful reply to `xid` carrying `results`.
    fn success(xid: u32, results: &[u8]) -> Vec<u8> {
        let mut msg = Vec::new();
        for word in [xid, 1, 0, 0, 0, 0] {
            msg.extend_from_slice(&word.to_be_bytes());
        }
        msg.extend_from_slice(results);
        let mut out = (0x8000_0000u32 | u32::try_from(msg.len()).expect("len")).to_be_bytes().to_vec();
        out.extend_from_slice(&msg);
        out
    }

    /// A call from the peer to (prog, vers, proc) with `args`.
    fn peer_call(xid: u32, prog: u32, procedure: u32, args: &[u8]) -> Vec<u8> {
        let mut msg = Vec::new();
        for word in [xid, 0, 2, prog, 1, procedure, 0, 0, 0, 0] {
            msg.extend_from_slice(&word.to_be_bytes());
        }
        msg.extend_from_slice(args);
        let mut out = (0x8000_0000u32 | u32::try_from(msg.len()).expect("len")).to_be_bytes().to_vec();
        out.extend_from_slice(&msg);
        out
    }

    /// Replies may come back in any order; each reaches its own call.
    #[::tokio::test]
    async fn replies_are_matched_to_calls_by_transaction_id() {
        let (transport, driver, mut peer) = pair(None);
        let driving = ::tokio::spawn(driver.run());

        let t1 = transport.clone();
        let first = ::tokio::spawn(async move { t1.call::<u32, u32>(100_003, 4, 1, &1).await });
        let (xid1, _) = read_call(&mut peer).await;
        let t2 = transport.clone();
        let second = ::tokio::spawn(async move { t2.call::<u32, u32>(100_003, 4, 1, &2).await });
        let (xid2, _) = read_call(&mut peer).await;
        assert_ne!(xid1, xid2);
        assert_eq!(transport.in_flight(), 2);

        // Answer the second call first.
        peer.write_all(&success(xid2, &22u32.to_be_bytes())).await.expect("write");
        peer.write_all(&success(xid1, &11u32.to_be_bytes())).await.expect("write");
        assert_eq!(first.await.expect("join").expect("first"), 11);
        assert_eq!(second.await.expect("join").expect("second"), 22);
        assert_eq!(transport.in_flight(), 0);
        driving.abort();
    }

    struct Recorder(Mutex<Vec<(u32, u32, Vec<u8>)>>);

    impl CallbackService for Recorder {
        fn call(&self, call: &IncomingCall<'_>) -> CallbackReply {
            self.0.lock().expect("lock").push((call.prog, call.procedure, call.args.to_vec()));
            CallbackReply::Success(vec![0, 0, 0, 9])
        }
    }

    /// The peer may call at any time: with nothing outstanding, and in the
    /// middle of one of this side's calls.
    #[::tokio::test]
    async fn the_peers_calls_are_served_while_idle_and_while_calling() {
        let recorder = Arc::new(Recorder(Mutex::new(Vec::new())));
        let (transport, driver, mut peer) = pair(Some(recorder.clone()));
        let driving = ::tokio::spawn(driver.run());

        // Idle: no call of ours is outstanding.
        peer.write_all(&peer_call(500, 0x4000_0000, 1, &[0, 0, 0, 5])).await.expect("write");
        let (xid, rest) = read_call(&mut peer).await;
        assert_eq!(xid, 500);
        // REPLY, MSG_ACCEPTED, AUTH_NONE verifier, SUCCESS, the results.
        assert_eq!(rest, [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);

        // Busy: the peer's call arrives ahead of the reply to ours.
        let t = transport.clone();
        let ours = ::tokio::spawn(async move { t.call::<Void, u32>(100_003, 4, 1, &Void).await });
        let (our_xid, _) = read_call(&mut peer).await;
        peer.write_all(&peer_call(501, 0x4000_0000, 1, &[])).await.expect("write");
        peer.write_all(&success(our_xid, &7u32.to_be_bytes())).await.expect("write");
        assert_eq!(read_call(&mut peer).await.0, 501);
        assert_eq!(ours.await.expect("join").expect("our call"), 7);

        let seen = recorder.0.lock().expect("lock").clone();
        assert_eq!(seen, [(0x4000_0000, 1, vec![0, 0, 0, 5]), (0x4000_0000, 1, vec![])]);
        driving.abort();
    }

    /// With no service, the peer's calls are refused, not treated as errors.
    #[::tokio::test]
    async fn without_a_service_the_peers_calls_get_prog_unavail() {
        let (transport, driver, mut peer) = pair(None);
        let driving = ::tokio::spawn(driver.run());
        peer.write_all(&peer_call(9, 0x4000_0000, 0, &[])).await.expect("write");
        let (xid, rest) = read_call(&mut peer).await;
        assert_eq!(xid, 9);
        assert_eq!(rest, [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], "accepted, PROG_UNAVAIL");
        assert!(!transport.is_closed(), "the connection is still usable");
        driving.abort();
    }

    /// A call whose future is dropped leaves the connection usable: its
    /// reply is discarded when it arrives, and the next call still works.
    #[::tokio::test]
    async fn a_dropped_call_does_not_disturb_the_connection() {
        let (transport, driver, mut peer) = pair(None);
        let driving = ::tokio::spawn(driver.run());

        let t = transport.clone();
        let abandoned = ::tokio::spawn(async move { t.call::<Void, u32>(100_003, 4, 1, &Void).await });
        let (old_xid, _) = read_call(&mut peer).await;
        abandoned.abort();
        assert!(abandoned.await.is_err(), "the task was cancelled");
        assert_eq!(transport.in_flight(), 0, "the dropped call is forgotten");

        let t = transport.clone();
        let next = ::tokio::spawn(async move { t.call::<Void, u32>(100_003, 4, 1, &Void).await });
        let (new_xid, _) = read_call(&mut peer).await;
        // The late reply to the dropped call, then the real one.
        peer.write_all(&success(old_xid, &1u32.to_be_bytes())).await.expect("write");
        peer.write_all(&success(new_xid, &2u32.to_be_bytes())).await.expect("write");
        assert_eq!(next.await.expect("join").expect("next"), 2);
        driving.abort();
    }

    /// When the peer closes, waiting calls and later calls both fail with
    /// the reason.
    #[::tokio::test]
    async fn the_end_of_the_connection_fails_waiting_and_later_calls() {
        let (transport, driver, mut peer) = pair(None);
        let driving = ::tokio::spawn(driver.run());

        let t = transport.clone();
        let waiting = ::tokio::spawn(async move { t.call::<Void, u32>(100_003, 4, 1, &Void).await });
        let (_xid, _call) = read_call(&mut peer).await;
        drop(peer);

        let err = waiting.await.expect("join").expect_err("the connection ended");
        assert!(matches!(err, RpcError::Io(_)), "got {err:?}");
        assert!(matches!(driving.await.expect("join"), RpcError::Io(_)));
        assert!(transport.is_closed());
        let later = transport.call::<Void, u32>(100_003, 4, 1, &Void).await.expect_err("closed");
        assert!(matches!(later, RpcError::Io(_)), "got {later:?}");
        assert!(!later.is_connection_reusable());
    }

    /// `call_as` sends the borrowed credential on that call only.
    #[::tokio::test]
    async fn a_borrowed_credential_is_per_call() {
        use crate::rpc::auth_flavor;
        use onc_xdr::Opaque;

        let (transport, driver, mut peer) = pair(None);
        let driving = ::tokio::spawn(driver.run());
        let own = opaque_auth { flavor: auth_flavor::AUTH_UNIX, body: Opaque::owned(vec![1, 1, 1, 1]) };
        transport.set_credential(own, opaque_auth::default());

        // After the xid: CALL, RPC version, program, version, procedure,
        // then the credential's flavor, length and body.
        let cred_of = |rest: &[u8]| rest[28..32].to_vec();
        let t = transport.clone();
        let borrowed = opaque_auth { flavor: auth_flavor::AUTH_UNIX, body: Opaque::owned(vec![9, 9, 9, 9]) };
        let a = ::tokio::spawn(async move { t.call_as::<Void, Void>(borrowed, 100_003, 4, 0, &Void).await });
        let (xid_a, rest_a) = read_call(&mut peer).await;
        assert_eq!(cred_of(&rest_a), [9, 9, 9, 9]);
        peer.write_all(&success(xid_a, &[])).await.expect("write");
        let Void = a.await.expect("join").expect("call_as");

        let t = transport.clone();
        let b = ::tokio::spawn(async move { t.call::<Void, Void>(100_003, 4, 0, &Void).await });
        let (xid_b, rest_b) = read_call(&mut peer).await;
        assert_eq!(cred_of(&rest_b), [1, 1, 1, 1], "the transport's own credential is untouched");
        peer.write_all(&success(xid_b, &[])).await.expect("write");
        let Void = b.await.expect("join").expect("call");
        driving.abort();
    }

    /// A peer that calls without reading its answers is cut off.
    #[::tokio::test]
    async fn a_flood_of_calls_ends_the_connection() {
        // A small pipe, so the answers back up in the queue.
        let (ours, mut theirs) = ::tokio::io::duplex(64);
        let (r, w) = ::tokio::io::split(ours);
        let (transport, driver) = MuxTransport::new(TokioIo::new(r), TokioIo::new(w));
        let driving = ::tokio::spawn(driver.run());

        let flood = ::tokio::spawn(async move {
            for xid in 0..u32::try_from(MAX_QUEUED_CALLBACK_REPLIES * 4).unwrap() {
                if theirs.write_all(&peer_call(xid, 1, 0, &[])).await.is_err() {
                    break;
                }
            }
            theirs
        });
        let err = driving.await.expect("join");
        assert!(matches!(err, RpcError::Io(_)), "got {err:?}");
        assert!(transport.is_closed());
        drop(flood.await);
    }
}
