//! RPC client implementation

use std::fmt::Debug;
use std::sync::Arc;

use crate::rpc::callback::{CallbackService, answer_call, is_call};
use crate::rpc::{RPC_VERSION_2, call_body, fragment_header, msg_body, opaque_auth, reply_body, rpc_msg};
use onc_xdr::{Pack, Unpack};

use crate::error::RpcError;
use crate::transport::io::{AsyncRead, AsyncWrite};

/// Largest RPC reply this client will accept, summed across all of its
/// record-marking fragments.
///
/// Generous against real servers -- Linux knfsd's default `rtmax` is 1 MiB --
/// and small enough that a forged fragment header cannot exhaust memory.
const MAX_REPLY_BYTES: u32 = 8 * 1024 * 1024;

/// Generic ONC RPC v2 client over a single connection.
///
/// Not tied to any one RPC program: [`call`](Self::call) takes the program,
/// version, and procedure numbers, so the same client drives NFSv2, NFSv3,
/// NFSv4, MOUNT, and the portmapper.
pub struct RpcClient<IO> {
    io: IO,
    xid: u32,
    /// Credential asserting the caller's identity, sent with every call.
    ///
    /// Public so it can be replaced mid-session.  Under AUTH_SYS the
    /// credential is re-sent per call rather than established once at
    /// handshake time, so changing it here changes the claimed identity of
    /// the next call without disturbing the connection.
    pub credential: opaque_auth<'static>,
    /// Verifier accompanying the credential.
    ///
    /// AUTH_SYS has nothing to verify and always sends AUTH_NONE here
    /// (RFC 5531 Appendix A); the field matters for AUTH_DH and RPCSEC_GSS.
    pub verifier: opaque_auth<'static>,
    /// Reply verifier of the most recent call whose reply was `MSG_ACCEPTED`,
    /// whatever its `accept_stat`; `None` when that verifier was an empty
    /// AUTH_NONE one, and when the call got no accepted reply.
    ///
    /// The verifier of an accepted reply that reports an error is kept
    /// because RFC 9289 sec. 4.1 needs it: a server answers the AUTH_TLS
    /// probe with its token even when the reply's `accept_stat` is not
    /// SUCCESS, as when the probe names a program version it does not have.
    ///
    /// When the server returns a reply verifier with flavor AUTH_SHORT (2),
    /// the body is an opaque session token that can be replayed as a
    /// credential on subsequent calls (RFC 1057 S9.2). A server that supports
    /// RPC-with-TLS answers an AUTH_TLS NULL probe with an AUTH_NONE verifier
    /// whose body is "STARTTLS" (RFC 9289 sec. 4.1); that is kept too.
    pub reply_verf: Option<opaque_auth<'static>>,
    /// What answers calls the peer sends on this connection; `None` answers
    /// them all `PROG_UNAVAIL`.
    callbacks: Option<Arc<dyn CallbackService>>,
}

impl<IO> Debug for RpcClient<IO> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        f.debug_struct("RpcClient").finish()
    }
}

impl<IO> RpcClient<IO>
where
    IO: AsyncRead + AsyncWrite + Send,
{
    /// Create a new RPC client. XID is initialized to a random value.
    pub fn new(io: IO) -> Self {
        Self::new_with_auth(io, opaque_auth::default(), opaque_auth::default())
    }

    /// Create a new RPC client with custom credential and verifier.
    pub fn new_with_auth(io: IO, credential: opaque_auth<'static>, verifier: opaque_auth<'static>) -> Self {
        Self { io, xid: fastrand::u32(..), credential, verifier, reply_verf: None, callbacks: None }
    }

    /// Answer calls the peer sends on this connection with `service`.
    ///
    /// A server may send calls of its own down a connection the client
    /// opened: NFSv4.1 delivers its callbacks that way (RFC 8881
    /// sec. 2.10.3.1). They are read and answered while a
    /// [`call`](Self::call) waits for its reply, or by
    /// [`serve_one`](Self::serve_one) when the client has nothing to send.
    pub fn set_callback_service(&mut self, service: Option<Arc<dyn CallbackService>>) {
        self.callbacks = service;
    }

    /// Call an RPC procedure
    ///
    /// # Errors
    ///
    /// On a successful return the connection is in a clean state and may be
    /// reused for the next call. When an error is returned, use
    /// [`RpcError::is_connection_reusable`] to decide whether the
    /// connection can be kept.
    pub async fn call<C, R>(&mut self, prog: u32, vers: u32, procedure: u32, args: &C) -> Result<R, RpcError>
    where
        R: Unpack,
        C: Pack + Send + Sync,
    {
        let call = call_body { rpcvers: RPC_VERSION_2, prog, vers, proc: procedure, cred: self.credential.borrow(), verf: self.verifier.borrow() };
        let msg = rpc_msg { xid: self.xid, body: msg_body::CALL(call) };
        self.xid = self.xid.wrapping_add(1);

        self.reply_verf = None;
        Self::send_call(&mut self.io, &msg, args).await?;
        let (result, reply_verf) = self.recv_reply_with_verf::<R>(msg.xid).await?;
        self.reply_verf = reply_verf;
        result
    }

    /// Read one call from the peer and answer it.
    ///
    /// For a client that holds something the server may ask for back -- a
    /// delegation, a layout -- and has nothing of its own to send: this
    /// waits for the server's next call. Do not use it with a call of this
    /// client's outstanding; its reply would arrive here.
    ///
    /// Like [`call`](Self::call), this must run to completion: dropping it
    /// part way through a record leaves the stream out of step.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::UnexpectedXid`] when the record that arrives is a
    /// reply, which with no call outstanding belongs to nothing, and an I/O
    /// error when the connection fails.
    pub async fn serve_one(&mut self) -> Result<(), RpcError> {
        let record = read_record(&mut self.io).await?;
        if !is_call(&record) {
            return Err(RpcError::UnexpectedXid);
        }
        self.answer(&record).await
    }

    async fn answer(&mut self, record: &[u8]) -> Result<(), RpcError> {
        let reply = answer_call(record, self.callbacks.as_deref())?;
        self.io.async_write_all(&reply).await?;
        self.io.async_flush().await?;
        Ok(())
    }

    async fn send_call<T>(io: &mut IO, msg: &rpc_msg<'_, '_>, args: &T) -> Result<(), RpcError>
    where
        T: Pack + Send + Sync,
    {
        let buf = encode_call(msg, args)?;
        io.async_write_all(&buf).await?;
        io.async_flush().await?;
        Ok(())
    }

    /// Read the reply to call `xid`, answering any calls the peer sends
    /// first. Returns the decoded result and the reply verifier (if any --
    /// servers may return AUTH_SHORT tokens here).
    async fn recv_reply_with_verf<T>(&mut self, xid: u32) -> Result<(Result<T, RpcError>, Option<opaque_auth<'static>>), RpcError>
    where
        T: Unpack,
    {
        loop {
            let record = read_record(&mut self.io).await?;
            if is_call(&record) {
                // The peer's own call, sent ahead of the reply this side is
                // waiting for. Answer it and keep waiting.
                self.answer(&record).await?;
                continue;
            }
            return Ok(parse_reply_and_verf(record, xid));
        }
    }

    /// Send a batched call without waiting for a reply (RFC 5531 sec 8.4.1).
    ///
    /// Batching allows sending an arbitrarily large sequence of call
    /// messages without waiting for replies.  The batch is typically
    /// flushed by a final non-batched call.
    ///
    /// # Errors
    ///
    /// Returns an `RpcError` when the request cannot be encoded or written; no reply is read.
    pub async fn send_batch<C>(&mut self, prog: u32, vers: u32, procedure: u32, args: &C) -> Result<(), RpcError>
    where
        C: Pack + Send + Sync,
    {
        let call = call_body { rpcvers: RPC_VERSION_2, prog, vers, proc: procedure, cred: self.credential.borrow(), verf: self.verifier.borrow() };
        let msg = rpc_msg { xid: self.xid, body: msg_body::CALL(call) };
        self.xid = self.xid.wrapping_add(1);
        Self::send_call(&mut self.io, &msg, args).await
    }
}

/// One call as a record: the record mark, the RPC header, the arguments.
pub(crate) fn encode_call<T: Pack>(msg: &rpc_msg<'_, '_>, args: &T) -> Result<Vec<u8>, RpcError> {
    let total_len = msg.packed_size() + args.packed_size();
    if !total_len.is_multiple_of(4) {
        return Err(RpcError::WrongLength);
    }

    // A fragment header encodes its length in 31 bits -- the top bit is the
    // EOF flag -- so one fragment cannot carry 2 GiB or more.  Reject here
    // rather than let fragment_header::new trip its assert.
    let fragment_len = u32::try_from(total_len).ok().filter(|len| *len <= fragment_header::MASK).ok_or(RpcError::WrongLength)?;
    let fragment_header = fragment_header::new(fragment_len, true);
    let mut buf = Vec::with_capacity(total_len + 4);
    // Byte counts are discarded here; buf.len() below is the real check
    // that what was packed matches what packed_size() promised.
    let _ = fragment_header.pack(&mut buf)?;
    let _ = msg.pack(&mut buf)?;
    let _ = args.pack(&mut buf)?;
    if buf.len() - 4 != total_len {
        return Err(RpcError::WrongLength);
    }
    Ok(buf)
}

/// Read one complete record, reassembling its fragments (RFC 5531 sec. 11).
pub(crate) async fn read_record(io: &mut impl AsyncRead) -> Result<Vec<u8>, RpcError> {
    let mut assembled = Vec::new();
    loop {
        let mut hdr_buf = [0u8; 4];
        io.async_read_exact(&mut hdr_buf).await?;
        let frag: fragment_header = hdr_buf.into();
        let frag_len = frag.fragment_length();

        // Guard total assembled size against allocation amplification.
        // The fragment body has not been read, so the stream is now out of
        // step: the error must be one that marks the connection unusable.
        let new_total = assembled.len().saturating_add(frag_len as usize);
        if new_total > MAX_REPLY_BYTES as usize {
            return Err(RpcError::FragmentedReply);
        }

        let start = assembled.len();
        assembled.resize(new_total, 0);
        #[expect(clippy::indexing_slicing, reason = "start..new_total is in range: start was the old len, new_total is the current len")]
        io.async_read_exact(&mut assembled[start..]).await?;

        if frag.eof() {
            return Ok(assembled);
        }
    }
}

/// Decode the reply in `record` as the answer to call `xid`.
pub(crate) fn parse_reply<T: Unpack>(record: Vec<u8>, xid: u32) -> Result<(T, Option<opaque_auth<'static>>), RpcError> {
    let (result, verf) = parse_reply_and_verf(record, xid);
    result.map(|value| (value, verf))
}

/// Decode the reply in `record` as the answer to call `xid`, and return the
/// verifier of an accepted reply beside the call's outcome.
///
/// The verifier belongs to the reply, not to its result: a `MSG_ACCEPTED`
/// reply carries one whatever its `accept_stat` (RFC 5531 sec. 9), so it is
/// returned for a call the server accepted and then failed, too.
fn parse_reply_and_verf<T: Unpack>(record: Vec<u8>, xid: u32) -> (Result<T, RpcError>, Option<opaque_auth<'static>>) {
    let total_len = record.len();
    let mut cursor = std::io::Cursor::new(record);
    let resp_msg = match rpc_msg::unpack(&mut cursor) {
        Ok((msg, _)) => msg,
        Err(e) => return (Err(e.into()), None),
    };

    if resp_msg.xid != xid {
        return (Err(RpcError::UnexpectedXid), None);
    }

    let reply = match resp_msg.body {
        msg_body::REPLY(reply_body::MSG_ACCEPTED(reply)) => reply,
        msg_body::REPLY(reply_body::MSG_DENIED(r)) => return (Err(RpcError::from(r)), None),
        msg_body::CALL(_) => return (Err(RpcError::UnexpectedCall), None),
    };

    // Surface the reply verifier -- AUTH_SHORT tokens live here, and so
    // does the AUTH_NONE "STARTTLS" token that answers an AUTH_TLS probe
    // (RFC 9289 sec. 4.1). Only an empty AUTH_NONE verifier carries nothing.
    let reply_verf = opaque_auth { flavor: reply.verf.flavor, body: onc_xdr::Opaque::owned(reply.verf.body.as_ref().to_vec()) };
    let verf = if reply_verf.flavor == crate::rpc::auth_flavor::AUTH_NULL && reply_verf.body.as_ref().is_empty() { None } else { Some(reply_verf) };

    // try_from fails only for SUCCESS -- every other accept_stat maps to an
    // error, so falling through means the call was accepted.
    if let Ok(err) = RpcError::try_from(reply.reply_data) {
        return (Err(err), verf);
    }

    let result = T::unpack(&mut cursor).map_err(RpcError::from).and_then(|(value, _)| {
        if cursor.position() == total_len as u64 {
            Ok(value)
        } else {
            let pos = cursor.position();
            Err(RpcError::NotFullyParsed { buf: cursor.into_inner(), pos })
        }
    });
    (result, verf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use onc_xdr::Void;

    /// In-memory stream: replays a canned reply, swallows writes, counts flushes.
    struct ScriptedIo {
        reply: std::io::Cursor<Vec<u8>>,
        flushes: usize,
    }

    impl AsyncRead for ScriptedIo {
        fn async_read(&mut self, buf: &mut [u8]) -> impl Future<Output = std::io::Result<usize>> {
            std::future::ready(std::io::Read::read(&mut self.reply, buf))
        }
    }

    impl AsyncWrite for ScriptedIo {
        fn async_write(&mut self, buf: &[u8]) -> impl Future<Output = std::io::Result<usize>> {
            std::future::ready(Ok(buf.len()))
        }

        fn async_flush(&mut self) -> impl Future<Output = std::io::Result<()>> {
            self.flushes += 1;
            std::future::ready(Ok(()))
        }
    }

    fn client(reply: Vec<u8>) -> RpcClient<ScriptedIo> {
        RpcClient::new_with_auth(ScriptedIo { reply: std::io::Cursor::new(reply), flushes: 0 }, opaque_auth::default(), opaque_auth::default())
    }

    /// A fragment header claiming more than the limit is rejected before its
    /// body is read, so the error must mark the connection unusable.
    #[tokio::test]
    async fn oversized_reply_is_not_reusable() {
        let header = (fragment_header::MASK & (MAX_REPLY_BYTES + 4)) | 0x8000_0000;
        let mut rpc = client(header.to_be_bytes().to_vec());
        let err = rpc.call::<Void, Void>(100_003, 3, 0, &Void).await.expect_err("oversized reply must fail");
        assert!(matches!(err, RpcError::FragmentedReply), "got {err:?}");
        assert!(!err.is_connection_reusable(), "unread fragment data is still in the socket");
    }

    /// An accepted, successful reply to a Void call, carrying `verf_flavor`
    /// and `verf_body` as its verifier, for XID 7.
    fn accepted_reply(verf_flavor: u32, verf_body: &[u8]) -> Vec<u8> {
        // accept_stat SUCCESS, and a void result.
        accepted_reply_with(verf_flavor, verf_body, &[0])
    }

    /// An accepted reply for XID 7 whose verifier is followed by `tail`: the
    /// `accept_stat` and whatever that status carries.
    fn accepted_reply_with(verf_flavor: u32, verf_body: &[u8], tail: &[u32]) -> Vec<u8> {
        let mut msg = Vec::new();
        for word in [7u32, 1, 0, verf_flavor, u32::try_from(verf_body.len()).unwrap()] {
            msg.extend_from_slice(&word.to_be_bytes());
        }
        msg.extend_from_slice(verf_body);
        msg.resize(msg.len().next_multiple_of(4), 0);
        for word in tail {
            msg.extend_from_slice(&word.to_be_bytes());
        }
        let mut out = (0x8000_0000u32 | u32::try_from(msg.len()).unwrap()).to_be_bytes().to_vec();
        out.extend_from_slice(&msg);
        out
    }

    /// The RFC 9289 STARTTLS token rides in an AUTH_NONE reply verifier; an
    /// empty AUTH_NONE verifier is still reported as no verifier.
    #[tokio::test]
    async fn starttls_reply_verifier_is_kept() {
        let mut rpc = client(accepted_reply(0, b"STARTTLS"));
        rpc.xid = 7;
        let Void = rpc.call::<Void, Void>(100_003, 3, 0, &Void).await.unwrap();
        let verf = rpc.reply_verf.as_ref().expect("STARTTLS verifier kept");
        assert_eq!(verf.flavor, crate::rpc::auth_flavor::AUTH_NULL);
        assert_eq!(verf.body.as_ref(), b"STARTTLS");

        let mut rpc = client(accepted_reply(0, b""));
        rpc.xid = 7;
        let Void = rpc.call::<Void, Void>(100_003, 3, 0, &Void).await.unwrap();
        assert!(rpc.reply_verf.is_none());
    }

    /// The token is in the reply whatever the call's outcome: RFC 9289
    /// sec. 4.1 has a server answer the AUTH_TLS probe with it even when the
    /// reply's `accept_stat` is not SUCCESS. Here the probe names a program
    /// version the server lacks (`PROG_MISMATCH`, with the range it has), and
    /// a call that gets no accepted reply after that clears it.
    #[tokio::test]
    async fn the_verifier_of_an_accepted_reply_is_kept_when_the_call_fails() {
        let mut rpc = client(accepted_reply_with(0, b"STARTTLS", &[2, 4, 4]));
        rpc.xid = 7;
        let err = rpc.call::<Void, Void>(100_003, 3, 0, &Void).await.expect_err("the version is not served");
        assert!(matches!(err, RpcError::ProgMismatch { low: 4, high: 4 }), "{err:?}");
        let verf = rpc.reply_verf.as_ref().expect("the verifier of the accepted reply");
        assert_eq!((verf.flavor, verf.body.as_ref()), (crate::rpc::auth_flavor::AUTH_NULL, &b"STARTTLS"[..]));

        // The scripted reply is used up: the next call reads nothing, and
        // the verifier of the call before it is not left standing.
        let _lost = rpc.call::<Void, Void>(100_003, 3, 0, &Void).await.expect_err("no reply");
        assert!(rpc.reply_verf.is_none());
    }

    /// A call record from the server: xid, CALL, RPC version 2, the target,
    /// AUTH_NONE credential and verifier, then `args`.
    fn server_call(xid: u32, prog: u32, procedure: u32, args: &[u8]) -> Vec<u8> {
        let mut msg = Vec::new();
        for word in [xid, 0, 2, prog, 1, procedure, 0, 0, 0, 0] {
            msg.extend_from_slice(&word.to_be_bytes());
        }
        msg.extend_from_slice(args);
        let mut out = (0x8000_0000u32 | u32::try_from(msg.len()).unwrap()).to_be_bytes().to_vec();
        out.extend_from_slice(&msg);
        out
    }

    /// In-memory stream that replays a script and keeps what is written.
    struct Recording {
        input: std::io::Cursor<Vec<u8>>,
        written: Vec<u8>,
    }

    impl AsyncRead for Recording {
        fn async_read(&mut self, buf: &mut [u8]) -> impl Future<Output = std::io::Result<usize>> {
            std::future::ready(std::io::Read::read(&mut self.input, buf))
        }
    }

    impl AsyncWrite for Recording {
        fn async_write(&mut self, buf: &[u8]) -> impl Future<Output = std::io::Result<usize>> {
            self.written.extend_from_slice(buf);
            std::future::ready(Ok(buf.len()))
        }
    }

    struct Answer(Vec<u8>);

    impl CallbackService for Answer {
        fn call(&self, call: &crate::rpc::IncomingCall<'_>) -> crate::rpc::CallbackReply {
            if call.prog == 0x4000_0000 { crate::rpc::CallbackReply::Success(self.0.clone()) } else { crate::rpc::CallbackReply::ProgUnavail }
        }
    }

    /// The records in `bytes`, as (xid, `msg_type`) pairs.
    fn records(mut bytes: &[u8]) -> Vec<(u32, u32)> {
        let word = |b: &[u8], at: usize| u32::from_be_bytes(b[at..at + 4].try_into().unwrap());
        let mut out = Vec::new();
        while bytes.len() >= 12 {
            let len = (word(bytes, 0) & 0x7FFF_FFFF) as usize;
            out.push((word(bytes, 4), word(bytes, 8)));
            bytes = &bytes[4 + len..];
        }
        out
    }

    /// A server may call back before it answers. The call is answered and the
    /// client keeps waiting for its own reply; this used to fail the call
    /// with `UnexpectedCall`.
    #[tokio::test]
    async fn a_call_from_the_server_is_answered_before_the_reply() {
        let mut script = server_call(0xAAAA, 0x4000_0000, 1, &[]);
        script.extend_from_slice(&server_call(0xBBBB, 7, 0, &[]));
        script.extend_from_slice(&accepted_reply(0, b""));
        let mut rpc = RpcClient::new_with_auth(Recording { input: std::io::Cursor::new(script), written: Vec::new() }, opaque_auth::default(), opaque_auth::default());
        rpc.xid = 7;
        rpc.set_callback_service(Some(Arc::new(Answer(vec![0, 0, 0, 5]))));

        let Void = rpc.call::<Void, Void>(100_003, 4, 1, &Void).await.expect("our own call still succeeds");

        // Written: our call, then one reply per call the server made.
        assert_eq!(records(&rpc.io.written), [(7, 0), (0xAAAA, 1), (0xBBBB, 1)]);
        // A reply is a 4-byte record mark, then xid, REPLY, MSG_ACCEPTED, an
        // 8-byte verifier and the accept status: 28 bytes, plus any results.
        let end = rpc.io.written.len();
        // The first was served: SUCCESS, then the service's 4 bytes of results.
        let first_reply = &rpc.io.written[end - 28 - 32..end - 28];
        assert_eq!(&first_reply[first_reply.len() - 8..], [0, 0, 0, 0, 0, 0, 0, 5]);
        // The second named a program the service does not serve.
        let second_reply = &rpc.io.written[end - 28..];
        assert_eq!(&second_reply[second_reply.len() - 4..], [0, 0, 0, 1], "PROG_UNAVAIL");
    }

    /// With no service, the server's calls are still answered, not fatal.
    #[tokio::test]
    async fn without_a_service_server_calls_get_prog_unavail() {
        let mut script = server_call(0xCCCC, 0x4000_0000, 0, &[]);
        script.extend_from_slice(&accepted_reply(0, b""));
        let mut rpc = RpcClient::new_with_auth(Recording { input: std::io::Cursor::new(script), written: Vec::new() }, opaque_auth::default(), opaque_auth::default());
        rpc.xid = 7;
        let Void = rpc.call::<Void, Void>(100_003, 4, 1, &Void).await.expect("call");
        assert_eq!(records(&rpc.io.written), [(7, 0), (0xCCCC, 1)]);
        assert_eq!(&rpc.io.written[rpc.io.written.len() - 4..], [0, 0, 0, 1]);
    }

    /// `serve_one` answers a call when nothing is outstanding, and refuses a
    /// stray reply.
    #[tokio::test]
    async fn serve_one_answers_one_call() {
        let mut rpc = RpcClient::new_with_auth(Recording { input: std::io::Cursor::new(server_call(0xDDDD, 0x4000_0000, 1, &[])), written: Vec::new() }, opaque_auth::default(), opaque_auth::default());
        rpc.set_callback_service(Some(Arc::new(Answer(Vec::new()))));
        rpc.serve_one().await.expect("serve");
        assert_eq!(records(&rpc.io.written), [(0xDDDD, 1)]);

        let mut rpc = RpcClient::new_with_auth(Recording { input: std::io::Cursor::new(accepted_reply(0, b"")), written: Vec::new() }, opaque_auth::default(), opaque_auth::default());
        assert!(matches!(rpc.serve_one().await, Err(RpcError::UnexpectedXid)));
    }

    /// Every request is flushed before the client waits for the reply.
    #[tokio::test]
    async fn request_is_flushed_before_reading() {
        let mut rpc = client(Vec::new());
        let err = rpc.call::<Void, Void>(100_003, 3, 0, &Void).await.expect_err("empty stream has no reply");
        assert!(matches!(err, RpcError::Io(_)), "got {err:?}");
        assert_eq!(rpc.io.flushes, 1);
    }
}
