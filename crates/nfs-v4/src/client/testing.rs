//! A scripted transport for the client's unit tests.
//!
//! Each call is answered with the next step of a script: a canned COMPOUND
//! reply, a transport failure, or no answer at all. The requests are kept as
//! the bytes the client packed, with accessors for the fields at fixed
//! offsets -- the COMPOUND header and a leading SEQUENCE.
//!
//! The replies here are built by hand, field by field. The integration
//! suite's mock server builds its replies from the RFC XDR instead, and is
//! where the client is checked against a server that keeps state.

use std::collections::VecDeque;
use std::sync::Mutex;

use onc_rpc_client::RpcTransport;

use super::{MinorVersion, Nfs4Client, SessionParams};
use crate::ops::{OP_CREATE_SESSION, OP_EXCHANGE_ID, OP_RECLAIM_COMPLETE, OP_SEQUENCE};
use crate::wire_v41::{EXCHGID4_FLAG_CONFIRMED_R, SessionId4};

/// The session ID the scripted server hands out.
pub(crate) const SESSION: SessionId4 = [0x5E; 16];
/// The client ID the scripted server hands out.
pub(crate) const CLIENTID: u64 = 0x1122_3344_5566_7788;

/// What the transport does with one call.
pub(crate) enum Step {
    /// Answer with these bytes, a `COMPOUND4res`.
    Reply(Vec<u8>),
    /// Fail as a dropped connection would.
    Fail,
    /// Never answer.
    Hang,
}

/// A transport that follows a script and records what it was sent.
pub(crate) struct Scripted {
    steps: Mutex<VecDeque<Step>>,
    sent: Mutex<Vec<Vec<u8>>>,
}

impl Scripted {
    /// A client over a transport that will take these steps, in order.
    pub(crate) fn client(steps: Vec<Step>) -> Nfs4Client<Self> {
        Nfs4Client::new(Self { steps: Mutex::new(steps.into()), sent: Mutex::new(Vec::new()) })
    }

    /// A client answered with these replies, in order.
    pub(crate) fn replies(replies: Vec<Vec<u8>>) -> Nfs4Client<Self> {
        Self::client(replies.into_iter().map(Step::Reply).collect())
    }

    /// Add steps to the end of the script.
    pub(crate) fn then(&self, steps: Vec<Step>) {
        self.steps.lock().unwrap().extend(steps);
    }

    /// The requests sent so far.
    pub(crate) fn sent(&self) -> Vec<Request> {
        self.sent.lock().unwrap().iter().cloned().map(Request).collect()
    }

    /// How many steps of the script are left.
    pub(crate) fn remaining(&self) -> usize {
        self.steps.lock().unwrap().len()
    }
}

impl RpcTransport for Scripted {
    type Error = std::io::Error;

    async fn call<C, R>(&self, _prog: u32, _vers: u32, _proc: u32, args: &C) -> Result<R, std::io::Error>
    where
        C: onc_xdr::Pack + Send + Sync,
        R: onc_xdr::Unpack,
    {
        let mut request = Vec::new();
        let _n = args.pack(&mut request).map_err(std::io::Error::other)?;
        self.sent.lock().unwrap().push(request);
        let step = self.steps.lock().unwrap().pop_front().expect("a scripted step per call");
        match step {
            Step::Reply(bytes) => R::unpack(&mut std::io::Cursor::new(bytes)).map(|(r, _)| r).map_err(std::io::Error::other),
            Step::Fail => Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset)),
            Step::Hang => std::future::pending().await,
        }
    }

    async fn call_as<C, R>(&self, _cred: onc_rpc_client::rpc::opaque_auth<'static>, prog: u32, vers: u32, procedure: u32, args: &C) -> Result<R, std::io::Error>
    where
        C: onc_xdr::Pack + Send + Sync,
        R: onc_xdr::Unpack,
    {
        self.call(prog, vers, procedure, args).await
    }
}

/// One request, as the bytes of its `COMPOUND4args`.
///
/// The client always sends an empty tag, so the header is twelve bytes and
/// the first operation starts at offset 12.
#[derive(Debug, Clone)]
pub(crate) struct Request(pub(crate) Vec<u8>);

/// Offset of the first operation's opcode.
const FIRST_OP: usize = 12;
/// Bytes a SEQUENCE operation takes: opcode, session ID, four words.
const SEQUENCE_LEN: usize = 4 + 16 + 16;

impl Request {
    /// The big-endian word at `offset`.
    pub(crate) fn word(&self, offset: usize) -> u32 {
        u32::from_be_bytes(self.0[offset..offset + 4].try_into().unwrap())
    }

    /// The `minorversion` field.
    pub(crate) fn minorversion(&self) -> u32 {
        self.word(4)
    }

    /// How many operations the request holds.
    pub(crate) fn op_count(&self) -> u32 {
        self.word(8)
    }

    /// The first operation's opcode.
    pub(crate) fn first_op(&self) -> u32 {
        self.word(FIRST_OP)
    }

    /// The leading SEQUENCE, if the request starts with one:
    /// `(sequenceid, slotid, highest_slotid, cachethis)`.
    pub(crate) fn sequence(&self) -> Option<(u32, u32, u32, bool)> {
        (self.first_op() == OP_SEQUENCE && self.0[FIRST_OP + 4..FIRST_OP + 20] == SESSION).then(|| (self.word(FIRST_OP + 20), self.word(FIRST_OP + 24), self.word(FIRST_OP + 28), self.word(FIRST_OP + 32) != 0))
    }

    /// The opcode of the operation after a leading SEQUENCE.
    pub(crate) fn op_after_sequence(&self) -> u32 {
        self.word(FIRST_OP + SEQUENCE_LEN)
    }

    /// The word `offset` bytes into the arguments of the operation after a
    /// leading SEQUENCE.
    pub(crate) fn arg_after_sequence(&self, offset: usize) -> u32 {
        self.word(FIRST_OP + SEQUENCE_LEN + 4 + offset)
    }
}

/// Builds XDR by hand.
#[derive(Debug, Default, Clone)]
pub(crate) struct Xdr(pub(crate) Vec<u8>);

impl Xdr {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn u32(mut self, v: u32) -> Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub(crate) fn u64(mut self, v: u64) -> Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub(crate) fn bool(self, v: bool) -> Self {
        self.u32(u32::from(v))
    }

    /// Bytes with no length, as a fixed-size opaque is sent. The length
    /// must be a multiple of four.
    pub(crate) fn fixed(mut self, bytes: &[u8]) -> Self {
        assert_eq!(bytes.len() % 4, 0, "fixed opaques in these tests are word-aligned");
        self.0.extend_from_slice(bytes);
        self
    }

    /// A variable-length opaque or string: length, bytes, padding.
    pub(crate) fn opaque(mut self, bytes: &[u8]) -> Self {
        self.0.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
        self.0.extend_from_slice(bytes);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        self
    }

    /// A stateid with this seqid and a recognisable `other`.
    pub(crate) fn stateid(self, seqid: u32) -> Self {
        self.u32(seqid).fixed(&[0xAB; 12])
    }

    pub(crate) fn done(self) -> Vec<u8> {
        self.0
    }
}

/// A `COMPOUND4res`: each operation is (opcode, status, result body). The
/// COMPOUND's status is the last operation's.
pub(crate) fn compound_reply(ops: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let status = ops.last().map_or(0, |&(_, st, _)| st);
    let mut wire = Xdr::new().u32(status).u32(0).u32(u32::try_from(ops.len()).unwrap());
    for &(op, st, body) in ops {
        wire = wire.u32(op).u32(st).fixed(body);
    }
    wire.done()
}

/// The body of a successful SEQUENCE result on `slot`, granting slots up to
/// `highest`.
pub(crate) fn sequence_ok(sequenceid: u32, slot: u32, highest: u32, flags: u32) -> Vec<u8> {
    Xdr::new().fixed(&SESSION).u32(sequenceid).u32(slot).u32(highest).u32(highest).u32(flags).done()
}

/// A reply in the scripted session: a successful SEQUENCE for `sequenceid`
/// on slot 0, then `ops`.
pub(crate) fn in_session(sequenceid: u32, ops: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let seq = sequence_ok(sequenceid, 0, 3, 0);
    let mut all = vec![(OP_SEQUENCE, 0, seq.as_slice())];
    all.extend_from_slice(ops);
    compound_reply(&all)
}

/// A reply whose SEQUENCE failed with `status`.
pub(crate) fn sequence_failed(status: u32) -> Vec<u8> {
    compound_reply(&[(OP_SEQUENCE, status, &[])])
}

/// A successful `EXCHANGE_ID` reply for `clientid`, `SP4_NONE`.
pub(crate) fn exchange_id_reply(clientid: u64, sequenceid: u32, flags: u32) -> Vec<u8> {
    let body = Xdr::new()
        .u64(clientid)
        .u32(sequenceid)
        .u32(flags)
        .u32(0) // SP4_NONE
        .u64(7) // so_minor_id
        .opaque(b"major") // so_major_id
        .opaque(b"scope")
        .u32(0) // no implementation ID
        .done();
    compound_reply(&[(OP_EXCHANGE_ID, 0, &body)])
}

/// A successful `CREATE_SESSION` reply granting four fore-channel slots.
pub(crate) fn create_session_reply(sequence: u32) -> Vec<u8> {
    let chan = |maxreqs: u32| Xdr::new().u32(0).u32(1_049_600).u32(1_049_600).u32(8192).u32(16).u32(maxreqs).u32(0).done();
    let body = Xdr::new().fixed(&SESSION).u32(sequence).u32(0).fixed(&chan(4)).fixed(&chan(2)).done();
    compound_reply(&[(OP_CREATE_SESSION, 0, &body)])
}

/// A client that has opened a session speaking `minor`, over a script that
/// continues with `steps`.
///
/// The handshake takes three requests -- `EXCHANGE_ID`, `CREATE_SESSION`,
/// `RECLAIM_COMPLETE` -- and uses sequence 1 of slot 0, so the first request
/// after it carries sequence 2.
pub(crate) async fn session_client(minor: MinorVersion, steps: Vec<Step>) -> Nfs4Client<Scripted> {
    let client = Scripted::replies(vec![exchange_id_reply(CLIENTID, 1, 0), create_session_reply(1), in_session(1, &[(OP_RECLAIM_COMPLETE, 0, &[])])]);
    let session = client.open_session(&SessionParams::new("test-client", minor)).await.unwrap();
    assert_eq!(session.session_id(), &SESSION);
    client.transport().then(steps);
    client
}

/// `EXCHGID4_FLAG_CONFIRMED_R`, for scripts that recover a session.
pub(crate) const CONFIRMED: u32 = EXCHGID4_FLAG_CONFIRMED_R;
