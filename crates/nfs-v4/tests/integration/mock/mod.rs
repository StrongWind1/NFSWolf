//! An NFSv4 server in memory, for running the client end to end.
//!
//! It speaks ONC RPC over an in-process byte stream, so the client is used
//! exactly as against a real server: through a real transport, with record
//! marking, XIDs, and callbacks arriving on the client's own connection.
//!
//! The server is independent of the crate under test. Requests are decoded
//! by the RFC XDR interpreter ([`crate::oracle`]) and read by RFC field
//! name; status codes and operation numbers come from the RFC text; replies
//! are written by hand and checked against the RFC XDR before they are sent.
//! Anything the client sends that is not valid XDR for its type, and anything
//! the mock itself gets wrong, is recorded as a violation and fails the test
//! ([`MockServer::assert_clean`]).
//!
//! It keeps the state a server keeps: client IDs, sessions with slot tables
//! and a reply cache, NFSv4.0 state-owner sequences, opens with share
//! reservations, byte-range locks, delegations, layouts and background
//! copies. It is not a model of any one implementation; where servers
//! differ it does what the RFC says, with knobs ([`Knobs`]) for the
//! differences that matter to a client.

mod fs;
mod ops;
mod xdr;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
use tokio::sync::oneshot;

pub use fs::{Fs, Kind, ROOT};
pub use ops::{Delegate, Role, State, StateKind};
pub use xdr::{Args, R, W};

use crate::oracle::spec;

/// A named constant of the RFC XDR: a status code, an operation number, a
/// flag.
pub fn k(name: &str) -> u32 {
    u32::try_from(spec().constant(name)).unwrap_or_else(|_| panic!("{name} is not a 32-bit constant"))
}

/// NFS program number and version (RFC 7530 sec. 15).
const NFS_PROGRAM: u32 = 100_003;
const NFS_V4: u32 = 4;

/// One connection to the server.
struct Conn {
    writer: tokio::sync::Mutex<WriteHalf<DuplexStream>>,
    /// Callbacks sent on this connection and not yet answered, by XID.
    pending: Mutex<HashMap<u32, oneshot::Sender<Vec<u8>>>>,
    next_xid: AtomicU32,
}

struct Inner {
    state: Mutex<State>,
    conns: Mutex<Vec<Arc<Conn>>>,
}

/// The mock server. Cheap to clone; all clones are one server.
#[derive(Clone)]
pub struct MockServer {
    inner: Arc<Inner>,
}

/// How the client answered a callback.
#[derive(Debug, Clone)]
pub enum CbOutcome {
    /// The call was accepted and executed: the decoded `CB_COMPOUND4res`.
    Reply(Args),
    /// The call was accepted with this `accept_stat` other than SUCCESS.
    NotExecuted(u32),
    /// The call was denied: `reject_stat` and, for an authentication
    /// error, the `auth_stat`.
    Denied(u32, u32),
}

impl CbOutcome {
    /// The reply, for a callback that must have been executed.
    pub fn reply(self) -> Args {
        match self {
            Self::Reply(args) => args,
            other => panic!("the callback was not executed: {other:?}"),
        }
    }
}

impl MockServer {
    /// A server over `fs`, with default knobs.
    pub fn new(fs: Fs) -> Self {
        Self { inner: Arc::new(Inner { state: Mutex::new(State::new(fs)), conns: Mutex::new(Vec::new()) }) }
    }

    /// The server's state: knobs to turn before a test, and what the server
    /// saw to assert on after.
    pub fn state(&self) -> MutexGuard<'_, State> {
        self.inner.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The node `path` names from the root, if there is one. Each name is
    /// bytes, matched exactly.
    pub fn resolve(&self, path: &[impl AsRef<[u8]>]) -> Option<u64> {
        self.state().fs.resolve(path)
    }

    /// The bytes of the file `path` names.
    pub fn file(&self, path: &[impl AsRef<[u8]>]) -> Vec<u8> {
        let state = self.state();
        let id = state.fs.resolve(path).unwrap_or_else(|| panic!("no file at {:?}", path.iter().map(|name| name.as_ref().escape_ascii().to_string()).collect::<Vec<_>>()));
        state.fs.data(id)
    }

    /// Fail if the client sent anything malformed or the mock answered with
    /// anything malformed.
    pub fn assert_clean(&self) {
        let violations = self.state().violations.clone();
        assert!(violations.is_empty(), "protocol violations:\n{}", violations.join("\n"));
    }

    /// A new connection to the server as a metadata server (or, for
    /// NFSv4.0, simply the server). Returns the client's end.
    pub fn connect(&self) -> DuplexStream {
        self.connect_as(Role::Mds)
    }

    /// A new connection to the server acting as pNFS data server `index`.
    pub fn connect_ds(&self, index: u8) -> DuplexStream {
        self.connect_as(Role::Ds(index))
    }

    fn connect_as(&self, role: Role) -> DuplexStream {
        let (client_end, server_end) = tokio::io::duplex(1 << 20);
        let (reader, writer) = tokio::io::split(server_end);
        let conn = Arc::new(Conn { writer: tokio::sync::Mutex::new(writer), pending: Mutex::new(HashMap::new()), next_xid: AtomicU32::new(0x7000_0000) });
        let id = {
            let mut conns = self.inner.conns.lock().unwrap();
            conns.push(Arc::clone(&conn));
            conns.len() - 1
        };
        drop(tokio::spawn(serve(Arc::clone(&self.inner), conn, id, role, reader)));
        client_end
    }

    /// The number of the connection made last, for callbacks that are
    /// addressed to a connection and not a session.
    pub fn last_connection(&self) -> usize {
        self.inner.conns.lock().unwrap().len() - 1
    }

    /// Send a `CB_COMPOUND` on the backchannel of `session`: `CB_SEQUENCE`,
    /// then `ops`, each an operation number and its encoded arguments.
    pub async fn callback(&self, session: [u8; 16], ops: Vec<(u32, Vec<u8>)>) -> CbOutcome {
        self.callback_stepping(session, 1, ops).await
    }

    /// [`callback`](Self::callback), with the backchannel slot's sequence
    /// ID moved on by `step` first: 1 for a new request, 0 to send the last
    /// sequence ID again as a retransmission would, more to skip ahead.
    pub async fn callback_stepping(&self, session: [u8; 16], step: u32, ops: Vec<(u32, Vec<u8>)>) -> CbOutcome {
        let (conn, program, minor, sequence) = {
            let mut state = self.state();
            let s = state.sessions.get_mut(&session).expect("callback on a session the server does not have");
            s.cb_sequence += step;
            (s.back_conn.expect("the session has no backchannel"), s.cb_program, s.minor, s.cb_sequence)
        };
        let mut args = W::new().str("").u32(minor).u32(0).u32(ops.len() as u32 + 1);
        // CB_SEQUENCE: session, sequence, slot 0 of 1, nothing cached, no
        // referring calls.
        args = args.u32(k("OP_CB_SEQUENCE")).raw(&session).u32(sequence).u32(0).u32(0).bool(false).u32(0);
        for (opnum, body) in &ops {
            if *opnum == k("OP_CB_RECALL_SLOT")
                && let Some(target) = body.get(..4).and_then(|b| <[u8; 4]>::try_from(b).ok()).map(u32::from_be_bytes)
                && let Some(sess) = self.state().sessions.get_mut(&session)
            {
                sess.target_highest_slotid = target;
            }
            args = args.u32(*opnum).raw(body);
        }
        self.call_back(conn, program, args.done()).await
    }

    /// Send a `CB_COMPOUND` of exactly these operations on connection
    /// `conn`: for NFSv4.0, which has no `CB_SEQUENCE` and names the client
    /// by `callback_ident`, and for sending what a server should not.
    pub async fn callback_raw(&self, conn: usize, program: u32, minor: u32, callback_ident: u32, ops: Vec<(u32, Vec<u8>)>) -> CbOutcome {
        let mut args = W::new().str("").u32(minor).u32(callback_ident).u32(ops.len() as u32);
        for (opnum, body) in ops {
            args = args.u32(opnum).raw(&body);
        }
        self.call_back(conn, program, args.done()).await
    }

    /// `CB_NULL` on connection `conn`: is anyone answering `program` there?
    pub async fn cb_null(&self, conn: usize, program: u32) -> CbOutcome {
        self.rpc_call(conn, program, 0, &[]).await
    }

    async fn call_back(&self, conn: usize, program: u32, args: Vec<u8>) -> CbOutcome {
        if let Err(e) = Args::decode("CB_COMPOUND4args", &args) {
            self.state().violations.push(format!("the mock built a malformed CB_COMPOUND: {e}"));
        }
        let outcome = self.rpc_call(conn, program, 1, &args).await;
        if let CbOutcome::Reply(reply) = &outcome {
            self.state().cb_replies.push(reply.clone());
        }
        outcome
    }

    /// Call procedure `procedure` of the callback program on connection
    /// `conn` and wait for the client's reply.
    async fn rpc_call(&self, conn: usize, program: u32, procedure: u32, args: &[u8]) -> CbOutcome {
        let conn = Arc::clone(&self.inner.conns.lock().unwrap()[conn]);
        let xid = conn.next_xid.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        drop(conn.pending.lock().unwrap().insert(xid, tx));
        // xid, CALL, RPC version 2, program, version 1, procedure, then a
        // null credential and verifier (RFC 5531 sec. 9).
        let call = W::new().u32(xid).u32(0).u32(2).u32(program).u32(1).u32(procedure).u32(0).u32(0).u32(0).u32(0).raw(args).done();
        write_record(&conn, &call).await;
        let reply = tokio::time::timeout(std::time::Duration::from_secs(10), rx).await.expect("the client did not answer the callback").expect("the connection closed before the callback was answered");

        // After the xid and REPLY: reply_stat.
        let word = |i: usize| u32::from_be_bytes(reply[i * 4..i * 4 + 4].try_into().unwrap());
        if word(2) != 0 {
            // MSG_DENIED: reject_stat, then auth_stat for AUTH_ERROR.
            return CbOutcome::Denied(word(3), if word(3) == 1 { word(4) } else { 0 });
        }
        // MSG_ACCEPTED: verifier (flavor, length, body), accept_stat.
        let verf_len = (word(4) as usize).next_multiple_of(4);
        let at = 20 + verf_len;
        let accept_stat = u32::from_be_bytes(reply[at..at + 4].try_into().unwrap());
        if accept_stat != 0 {
            return CbOutcome::NotExecuted(accept_stat);
        }
        let results = &reply[at + 4..];
        if procedure == 0 {
            return CbOutcome::Reply(Args::decode("CB_COMPOUND4res", &W::new().u32(0).str("").u32(0).done()).unwrap());
        }
        match Args::decode("CB_COMPOUND4res", results) {
            Ok(decoded) => CbOutcome::Reply(decoded),
            Err(e) => {
                self.state().violations.push(format!("the client's CB_COMPOUND reply is malformed: {e}"));
                CbOutcome::NotExecuted(u32::MAX)
            },
        }
    }
}

/// Write one record: a single fragment, marked last (RFC 5531 sec. 11).
async fn write_record(conn: &Conn, body: &[u8]) {
    let mut record = (0x8000_0000 | body.len() as u32).to_be_bytes().to_vec();
    record.extend_from_slice(body);
    let mut writer = conn.writer.lock().await;
    // A client that has gone away is the test's business, not an error here.
    drop(writer.write_all(&record).await);
    drop(writer.flush().await);
}

/// Read one record, joining its fragments. `None` at end of stream.
async fn read_record(reader: &mut ReadHalf<DuplexStream>) -> Option<Vec<u8>> {
    let mut record = Vec::new();
    loop {
        let mut mark = [0u8; 4];
        reader.read_exact(&mut mark).await.ok()?;
        let mark = u32::from_be_bytes(mark);
        let len = (mark & 0x7FFF_FFFF) as usize;
        let at = record.len();
        record.resize(at + len, 0);
        reader.read_exact(&mut record[at..]).await.ok()?;
        if mark & 0x8000_0000 != 0 {
            return Some(record);
        }
    }
}

/// Serve one connection until the client closes it.
async fn serve(inner: Arc<Inner>, conn: Arc<Conn>, id: usize, role: Role, mut reader: ReadHalf<DuplexStream>) {
    while let Some(record) = read_record(&mut reader).await {
        if record.len() < 8 {
            inner.state.lock().unwrap().violations.push(format!("a record of {} bytes is too short to be an RPC message", record.len()));
            continue;
        }
        let xid = u32::from_be_bytes(record[0..4].try_into().unwrap());
        if record[4..8] == [0, 0, 0, 1] {
            // A reply: to a callback this server sent.
            match conn.pending.lock().unwrap().remove(&xid) {
                Some(waiter) => drop(waiter.send(record)),
                None => inner.state.lock().unwrap().violations.push(format!("a reply to xid {xid:#x}, which the server never sent")),
            }
            continue;
        }
        let reply = answer(&inner, id, role, xid, &record);
        write_record(&conn, &reply).await;
    }
    // The connection is gone; a session whose backchannel it carried has none.
    let mut state = inner.state.lock().unwrap();
    for session in state.sessions.values_mut() {
        if session.back_conn == Some(id) {
            session.back_conn = None;
        }
    }
}

/// Answer one RPC call.
fn answer(inner: &Inner, conn: usize, role: Role, xid: u32, record: &[u8]) -> Vec<u8> {
    // MSG_ACCEPTED with a null verifier, then the accept_stat.
    let accepted = |stat: u32| W::new().u32(xid).u32(1).u32(0).u32(0).u32(0).u32(stat);
    let mut state = inner.state.lock().unwrap();
    let Some((program, version, procedure, args)) = parse_call(record) else {
        state.violations.push("an RPC call that does not parse".into());
        return accepted(4).done(); // GARBAGE_ARGS
    };
    if program != NFS_PROGRAM {
        return accepted(1).done(); // PROG_UNAVAIL
    }
    if version != NFS_V4 {
        return accepted(2).u32(NFS_V4).u32(NFS_V4).done(); // PROG_MISMATCH
    }
    match procedure {
        0 => accepted(0).done(),
        1 => match state.compound(conn, role, args) {
            Ok(reply) => accepted(0).raw(&reply).done(),
            Err(why) => {
                state.violations.push(format!("COMPOUND arguments are not valid XDR: {why}"));
                accepted(4).done()
            },
        },
        _ => accepted(3).done(), // PROC_UNAVAIL
    }
}

/// Split an RPC call into program, version, procedure and arguments.
fn parse_call(record: &[u8]) -> Option<(u32, u32, u32, &[u8])> {
    let word = |i: usize| record.get(i * 4..i * 4 + 4).map(|b| u32::from_be_bytes(b.try_into().unwrap()));
    // xid, CALL, rpcvers, prog, vers, proc, then credential and verifier,
    // each a flavor and a counted body.
    if word(1)? != 0 || word(2)? != 2 {
        return None;
    }
    let mut at = 24;
    for _ in 0..2 {
        let len = u32::from_be_bytes(record.get(at + 4..at + 8)?.try_into().ok()?) as usize;
        at += 8 + len.next_multiple_of(4);
    }
    Some((word(3)?, word(4)?, word(5)?, record.get(at..)?))
}
