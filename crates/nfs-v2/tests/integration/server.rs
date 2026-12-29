//! An NFSv2 server in memory, behind the `RpcTransport` seam.
//!
//! The client under test calls it exactly as it would call a socket-backed
//! transport. The server shares no code with the crate's codec. It reads each
//! request through the interpreter of RFC 1094's XDR, by the RFC's field
//! names, and it builds each reply as a value with the RFC's names, which the
//! interpreter must read back unchanged from the bytes before the client sees
//! them. A request or reply of the wrong shape fails the call that made it,
//! and a field the client encodes or decodes in the wrong place arrives as a
//! wrong value in the test.
//!
//! In between is a small file system, with what a client has to cope with
//! switched on by [`Behaviour`]: paged directories, a listing that never ends
//! or cannot move on, short reads, a refused name.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::{Mutex, OnceLock};

use onc_rpc_client::RpcTransport;
use onc_rpc_client::rpc::opaque_auth;
use onc_xdr::{Pack, Unpack};
use xdr_oracle::{Leaf, Value};

use crate::spec::spec;

/// The root directory's number.
const ROOT_ID: u64 = 1;

/// What fills a handle after the object's number. A handle is `FHSIZE`
/// opaque bytes (RFC 1094 sec. 2.3.3) and the server compares every one of
/// them, so a handle the client cuts short, pads or reorders comes back stale.
const HANDLE_TAIL: &[u8; 24] = b"in-process NFSv2 server.";

/// The owner of everything created. A server takes it from the caller's
/// credential (RFC 1094 sec. 3.3), which a call made in process does not
/// carry.
pub const OWNER: (u32, u32) = (1000, 100);

/// The `fsid` of every object: there is one file system.
pub const FSID: u32 = 0x2049_0002;

/// The `blocksize` of every object.
pub const BLOCK_SIZE: u32 = 4096;

/// What STATFS answers: `tsize`, `bsize`, `blocks`, `bfree` and `bavail`
/// (RFC 1094 sec. 2.2.18), no two alike so that a swap shows.
pub const STATFS: [u32; 5] = [8192, 4096, 1000, 600, 500];

/// The `rdev` of everything that is not a device. RFC 1094 sec. 2.3.5 gives
/// the field a meaning for NFCHR and NFBLK only; all ones is what the crate's
/// `NFS2_FIFO_DEV` documents the Linux server as sending for the rest.
pub const NO_DEVICE: u32 = u32::MAX;

/// The longest file the server keeps. A write or truncation past it is
/// refused with `NFSERR_FBIG` (RFC 1094 sec. 2.3.1), which also keeps a test
/// that writes near the end of the 32-bit offset range from allocating it.
const MAX_FILE: usize = 1 << 20;

/// The most calls one server answers. No test needs as many, so a client
/// that never stops asking fails its test here and does not hang it.
const MOST_CALLS: usize = 100_000;

/// The seconds of the server's clock before its first tick, far from any
/// time a test sets.
pub const CLOCK_EPOCH: u32 = 600_000_000;

/// The microseconds of every time the server's clock gives.
pub const CLOCK_USECONDS: u32 = 250;

/// The `sattr` value for "leave this as it is" (RFC 1094 sec. 2.3.6).
const IGNORED: u32 = u32::MAX;

/// A status of RFC 1094 sec. 2.3.1, by the name the RFC gives it. The number
/// that goes out is the one the RFC's XDR gives the name.
pub type Refusal = &'static str;

/// What a procedure whose result is a union answers: the name of the
/// `NFS_OK` arm and its value, or the status that is sent alone.
type Answer = Result<(&'static str, Value), Refusal>;

/// Seconds and microseconds (RFC 1094 sec. 2.3.4).
type Time = (u32, u32);

/// The root directory's handle.
pub fn root() -> [u8; 32] {
    handle(ROOT_ID)
}

fn handle(id: u64) -> [u8; 32] {
    let mut fh = [0; 32];
    fh[..8].copy_from_slice(&id.to_be_bytes());
    fh[8..].copy_from_slice(HANDLE_TAIL);
    fh
}

/// The byte at `offset` of a planted pattern file. The period is a prime, so
/// that reads of no other size keep step with it: bytes put at the wrong
/// offset do not look like the right ones.
pub fn pattern(offset: usize) -> u8 {
    (offset % PATTERN_PERIOD) as u8
}

const PATTERN_PERIOD: usize = 251;

/// One READ's worth of the pattern from any phase, built once: reading a
/// pattern file is then a copy and not a division for every byte.
fn pattern_run() -> &'static [u8] {
    static RUN: OnceLock<Vec<u8>> = OnceLock::new();
    RUN.get_or_init(|| (0..PATTERN_PERIOD + size("MAXDATA")).map(pattern).collect())
}

/// A size of RFC 1094 sec. 3.5, or the number of any other name its XDR
/// defines.
fn size(name: &str) -> usize {
    usize::try_from(spec().constant(name)).expect("a small constant")
}

fn number(name: &str) -> u32 {
    u32::try_from(spec().constant(name)).expect("a 32-bit constant")
}

/// What READDIR answers at one point of a listing, instead of the page that
/// is there.
#[derive(Clone, Copy, Debug)]
pub enum OddPage {
    /// No entry, and no `eof` either.
    Empty,
    /// The entries that belong there, each with the cookie the request came
    /// with: following the last of them asks for this page again.
    Stuck,
    /// This status.
    Refused(Refusal),
}

/// What the server does that a client has to cope with.
#[derive(Clone, Copy, Debug)]
pub struct Behaviour {
    /// Most entries in one READDIR reply. The request's `count` bounds the
    /// reply as well (RFC 1094 sec. 2.2.17).
    pub page: usize,
    /// Never set `eof`: past the last entry the server goes on answering
    /// with no entries and `eof` false.
    pub never_eof: bool,
    /// The READDIR that asks to go on after this many entries (none, for the
    /// start of the directory) gets this instead of its page.
    pub odd_page: Option<(usize, OddPage)>,
    /// Most bytes one READ returns. RFC 1094 sec. 2.2.7 has READ return "up
    /// to" what was asked for, so fewer is not the end of the file.
    pub max_read: usize,
    /// A name, and the status every procedure that names an entry by it is
    /// answered with.
    pub refused_name: Option<(&'static [u8], Refusal)>,
}

impl Default for Behaviour {
    fn default() -> Self {
        Self { page: 3, never_eof: false, odd_page: None, max_read: usize::MAX, refused_name: None }
    }
}

/// What a test can put in the root directory that no NFSv2 procedure makes.
#[derive(Clone, Copy, Debug)]
pub enum Planted {
    /// A regular file of this many bytes, none of them stored: the byte at
    /// each offset is [`pattern`] of it.
    Pattern(u32),
    /// A character device with this device number.
    CharDevice(u32),
    /// A FIFO.
    Fifo,
}

enum Kind {
    Dir(BTreeMap<Vec<u8>, u64>),
    File(Vec<u8>),
    Pattern(u32),
    Symlink(Vec<u8>),
    CharDevice(u32),
    Fifo,
}

struct Node {
    kind: Kind,
    parent: u64,
    /// The permission bits; the type bits are added when attributes are sent.
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    atime: Time,
    mtime: Time,
    ctime: Time,
}

/// One call the server received: the procedure, and its arguments as RFC
/// 1094's XDR reads them.
#[derive(Clone, Debug)]
pub struct Call {
    /// The procedure's name in the table of RFC 1094 sec. 2.2, without its
    /// `NFSPROC_`.
    pub name: &'static str,
    fields: BTreeMap<String, Leaf>,
}

impl Call {
    fn field(&self, path: &str) -> &Leaf {
        self.fields.get(path).unwrap_or_else(|| panic!("{}: no argument field {path:?} among {:?}", self.name, self.fields.keys()))
    }

    /// The number at `path`, which is a field path of the RFC's XDR:
    /// `offset`, `attributes.mtime.useconds`.
    pub fn u32(&self, path: &str) -> u32 {
        match self.field(path) {
            Leaf::Num(n) => u32::try_from(*n).expect("NFSv2 has no number wider than 32 bits"),
            Leaf::Bytes(_) => panic!("{}: {path} is opaque, not a number", self.name),
        }
    }

    /// The bytes at `path`. An argument that is a bare `fhandle` has no field
    /// to name, so its path is the empty one.
    pub fn bytes(&self, path: &str) -> &[u8] {
        match self.field(path) {
            Leaf::Bytes(bytes) => bytes,
            Leaf::Num(_) => panic!("{}: {path} is a number, not opaque", self.name),
        }
    }
}

struct State {
    nodes: BTreeMap<u64, Node>,
    next_id: u64,
    /// A logical clock: every change takes a new value.
    clock: u32,
    behaviour: Behaviour,
    /// The body `NFSPROC_ROOT` is answered with. Empty is what the RFC says.
    root_reply: Vec<u8>,
    /// Calls left until one gets no reply; `None` when none is to fail.
    fail_in: Option<u32>,
    calls: Vec<Call>,
}

/// The server. Tests reach it through the client's `transport()`.
pub struct Server {
    state: Mutex<State>,
}

/// The transport's error.
#[derive(Debug)]
pub enum Fault {
    /// The call got no reply, because the test asked for that.
    NoReply,
    /// The client's decoder refused the reply.
    Decode(String),
    /// The client's decoder accepted the reply and left part of it unread,
    /// which a transport takes for an error as well.
    Unread(String),
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoReply => f.write_str("connection reset"),
            Self::Decode(why) | Self::Unread(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for Fault {}

/// What the server sends back for one call.
enum Reply {
    /// Nothing: the result of a procedure the RFC's table gives `void`.
    Void,
    /// A value of the result type the table gives the procedure.
    Value(Value),
    /// Bytes the RFC has no type for. Only `NFSPROC_ROOT` is answered so,
    /// and only when a test has set its reply: RFC 1094 sec. 2.2.4 makes the
    /// result void, and what servers send in its place is not in the RFC to
    /// be checked against.
    OutsideTheRfc(Vec<u8>),
}

impl Server {
    pub fn new(behaviour: Behaviour) -> Self {
        let start = (CLOCK_EPOCH, CLOCK_USECONDS);
        let mut nodes = BTreeMap::new();
        nodes.insert(ROOT_ID, Node { kind: Kind::Dir(BTreeMap::new()), parent: ROOT_ID, mode: 0o755, uid: 0, gid: 0, nlink: 2, atime: start, mtime: start, ctime: start });
        Self { state: Mutex::new(State { nodes, next_id: ROOT_ID + 1, clock: CLOCK_EPOCH, behaviour, root_reply: Vec::new(), fail_in: None, calls: Vec::new() }) }
    }

    /// The calls received so far, in order.
    pub fn calls(&self) -> Vec<Call> {
        self.state.lock().unwrap().calls.clone()
    }

    /// The names of the procedures called so far, in order.
    pub fn procedures(&self) -> Vec<&'static str> {
        self.state.lock().unwrap().calls.iter().map(|call| call.name).collect()
    }

    /// Forget the calls recorded so far.
    pub fn clear_calls(&self) {
        self.state.lock().unwrap().calls.clear();
    }

    /// Make the `calls`-th call from now fail in the transport, with no
    /// reply at all.
    pub fn fail_rpc_in(&self, calls: u32) {
        self.state.lock().unwrap().fail_in = Some(calls);
    }

    /// Answer `NFSPROC_ROOT` with `body` from now on. An empty body is the
    /// void result of RFC 1094 sec. 2.2.4.
    pub fn answer_root_with(&self, body: &[u8]) {
        self.state.lock().unwrap().root_reply = body.to_vec();
    }

    /// Put `what` in the root directory under `name`, and return its handle.
    pub fn plant(&self, name: &[u8], what: Planted) -> [u8; 32] {
        let kind = match what {
            Planted::Pattern(size) => Kind::Pattern(size),
            Planted::CharDevice(number) => Kind::CharDevice(number),
            Planted::Fifo => Kind::Fifo,
        };
        handle(self.state.lock().unwrap().add(ROOT_ID, name, kind, 0o644))
    }

    /// Check a call against RFC 1094 and serve it: `None` when the test
    /// asked for this call to get no reply. A request or a reply the RFC's
    /// XDR does not allow fails the test here.
    fn exchange(&self, prog: u32, vers: u32, procedure: u32, args: &impl Pack) -> (&'static str, Option<Vec<u8>>) {
        let mut request = Vec::new();
        args.pack(&mut request).expect("the arguments encode");
        // The program, version and procedure numbers are the table's own
        // (RFC 1094 sec. 2.2), as are the names the call is known by after
        // this.
        let p = spec().procedures().iter().find(|p| (p.program, p.version, p.number) == (prog, vers, procedure)).unwrap_or_else(|| panic!("program {prog} version {vers} procedure {procedure} is not in the table of RFC 1094"));
        // What the client sent must be what the RFC says the procedure
        // takes, and it is read from here on by the RFC's field names.
        let mut fields = BTreeMap::new();
        if p.arg == "void" {
            assert!(request.is_empty(), "{}: arguments sent to a procedure that takes none", p.name);
        } else {
            spec().decode(&p.arg, &request).unwrap_or_else(|e| panic!("{}: the request is not a valid {}: {e}", p.name, p.arg)).flatten("", &mut fields);
        }
        let call = Call { name: p.name.trim_start_matches("NFSPROC_"), fields };
        let mut state = self.state.lock().unwrap();
        assert!(state.calls.len() < MOST_CALLS, "{}: more than {MOST_CALLS} calls, so the client is not going to stop", p.name);
        state.calls.push(call.clone());
        if let Some(left) = state.fail_in {
            state.fail_in = (left > 1).then(|| left - 1);
            if left <= 1 {
                return (p.name.as_str(), None);
            }
        }
        let reply = state.dispatch(&call);
        drop(state);
        let bytes = match reply {
            Reply::Void => {
                assert_eq!(p.res, "void", "{}: the server sent nothing for a result that is not void", p.name);
                Vec::new()
            },
            Reply::Value(meant) => {
                // The bytes must be a valid result, and the RFC's XDR must
                // read out of them the fields the server put in, under the
                // names it put them in by.
                let bytes = meant.to_bytes();
                let read = spec().decode(&p.res, &bytes).unwrap_or_else(|e| panic!("{}: the server's reply is not a valid {}: {e}", p.name, p.res));
                assert_eq!(read, meant, "{}: the RFC's XDR reads the reply differently from what the server meant", p.name);
                bytes
            },
            Reply::OutsideTheRfc(bytes) => bytes,
        };
        if call.name == "READDIR" {
            // RFC 1094 sec. 2.2.17: entries "with a total size of up to
            // 'count' bytes".
            assert!(bytes.len() <= call.u32("count") as usize, "READDIR: a reply of {} bytes to a request for {}", bytes.len(), call.u32("count"));
        }
        (p.name.as_str(), Some(bytes))
    }

    fn serve<C: Pack, R: Unpack>(&self, prog: u32, vers: u32, procedure: u32, args: &C) -> Result<R, Fault> {
        let (name, reply) = self.exchange(prog, vers, procedure, args);
        let reply = reply.ok_or(Fault::NoReply)?;
        let mut input = Cursor::new(&reply);
        let (value, used) = R::unpack(&mut input).map_err(|e| Fault::Decode(format!("{name}: the reply does not decode: {e}")))?;
        // A transport hands a decoder the whole body and expects all of it
        // read, by the decoder's own count as well as in fact.
        let read = usize::try_from(input.position()).map_err(|e| Fault::Unread(e.to_string()))?;
        if read == reply.len() && used == reply.len() { Ok(value) } else { Err(Fault::Unread(format!("{name}: the client read {read} bytes and counted {used} of a {}-byte reply", reply.len()))) }
    }
}

impl RpcTransport for Server {
    type Error = Fault;

    async fn call<C, R>(&self, prog: u32, vers: u32, procedure: u32, args: &C) -> Result<R, Fault>
    where
        C: Pack + Send + Sync,
        R: Unpack,
    {
        self.serve(prog, vers, procedure, args)
    }

    async fn call_as<C, R>(&self, _cred: opaque_auth<'static>, prog: u32, vers: u32, procedure: u32, args: &C) -> Result<R, Fault>
    where
        C: Pack + Send + Sync,
        R: Unpack,
    {
        self.serve(prog, vers, procedure, args)
    }
}

/// A structure: its fields by the names the RFC's XDR gives them, in its
/// order.
fn record<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Struct(fields.into_iter().map(|(name, value)| (name.to_owned(), value)).collect())
}

fn time((seconds, useconds): Time) -> Value {
    record([("seconds", Value::U32(seconds)), ("useconds", Value::U32(useconds))])
}

/// A result that is a union switched on `status`: on `NFS_OK` the arm, and
/// otherwise the status alone, since every other arm is void.
fn union(answer: Answer) -> Reply {
    let (status, arm) = match answer {
        Ok((arm, value)) => ("NFS_OK", Some((arm.to_owned(), Box::new(value)))),
        Err(refusal) => (refusal, None),
    };
    Reply::Value(Value::Union { disc_name: "status".to_owned(), disc: number(status), arm })
}

/// A result that is a bare `stat`.
fn bare(outcome: Result<(), Refusal>) -> Reply {
    Reply::Value(Value::U32(number(outcome.err().unwrap_or("NFS_OK"))))
}

/// `at.name`, or `name` when the structure is the whole argument.
fn under(at: &str, name: &str) -> String {
    if at.is_empty() { name.to_owned() } else { format!("{at}.{name}") }
}

/// The first two bytes of every cookie the server gives out. A cookie is
/// `COOKIESIZE` opaque bytes that mean something to the server alone (RFC
/// 1094 sec. 2.2.17 and 3.5); these use all four, so that a client has to
/// return them as they came.
const COOKIE_TAG: [u8; 2] = [0xC0, 0x0C];

/// The cookie of the entry after which `position` entries have been listed.
fn cookie(position: usize) -> Vec<u8> {
    let position = u16::try_from(position).expect("a directory of fewer than 65536 entries");
    [COOKIE_TAG, position.to_be_bytes()].concat()
}

/// How many entries precede the point a cookie stands for. "The special
/// cookie zero (all bits zero)" is the start of the directory (RFC 1094
/// sec. 2.2.17). A cookie the server never gave out is the client's mistake.
fn position(cookie: &[u8]) -> usize {
    match cookie {
        [0, 0, 0, 0] => 0,
        [tag_0, tag_1, high, low] if [*tag_0, *tag_1] == COOKIE_TAG => usize::from(u16::from_be_bytes([*high, *low])),
        other => panic!("READDIR: {other:02x?} is not a cookie this server gave out"),
    }
}

impl State {
    fn now(&mut self) -> Time {
        self.clock += 1;
        (self.clock, CLOCK_USECONDS)
    }

    /// The object a handle names. RFC 1094 sec. 2.3.1 has one status for a
    /// handle that names nothing, whether the object is gone or the bytes
    /// were never a handle: `NFSERR_STALE`.
    fn id(&self, fh: &[u8]) -> Result<u64, Refusal> {
        let (number, tail) = fh.split_first_chunk::<8>().ok_or("NFSERR_STALE")?;
        let id = u64::from_be_bytes(*number);
        if tail == HANDLE_TAIL && self.nodes.contains_key(&id) { Ok(id) } else { Err("NFSERR_STALE") }
    }

    fn node(&self, id: u64) -> &Node {
        self.nodes.get(&id).expect("a node that exists")
    }

    fn node_mut(&mut self, id: u64) -> &mut Node {
        self.nodes.get_mut(&id).expect("a node that exists")
    }

    fn entries(&self, id: u64) -> Result<&BTreeMap<Vec<u8>, u64>, Refusal> {
        match &self.node(id).kind {
            Kind::Dir(entries) => Ok(entries),
            _ => Err("NFSERR_NOTDIR"),
        }
    }

    fn entries_mut(&mut self, id: u64) -> &mut BTreeMap<Vec<u8>, u64> {
        match &mut self.node_mut(id).kind {
            Kind::Dir(entries) => entries,
            _ => panic!("checked to be a directory"),
        }
    }

    /// `fattr` (RFC 1094 sec. 2.3.5).
    fn attrs(&self, id: u64) -> Value {
        let n = self.node(id);
        // The type goes out twice, in `type` and in the mode bits the same
        // section lists for it. A FIFO has neither there: it is sent as the
        // crate's `NFS2_FIFO_DEV` documents the Linux server sending it, a
        // character device with the device number of what is not a device,
        // and with the mode bits UNIX gives a FIFO.
        let (file_type, type_bits, size, rdev, nlink) = match &n.kind {
            Kind::Dir(entries) => ("NFDIR", 0o040_000, BLOCK_SIZE, NO_DEVICE, 2 + entries.values().filter(|child| matches!(self.node(**child).kind, Kind::Dir(_))).count() as u32),
            Kind::File(data) => ("NFREG", 0o100_000, data.len() as u32, NO_DEVICE, n.nlink),
            Kind::Pattern(size) => ("NFREG", 0o100_000, *size, NO_DEVICE, n.nlink),
            Kind::Symlink(target) => ("NFLNK", 0o120_000, target.len() as u32, NO_DEVICE, n.nlink),
            Kind::CharDevice(number) => ("NFCHR", 0o020_000, 0, *number, n.nlink),
            Kind::Fifo => ("NFCHR", 0o010_000, 0, NO_DEVICE, n.nlink),
        };
        record([
            ("type", Value::U32(number(file_type))),
            ("mode", Value::U32(type_bits | n.mode)),
            ("nlink", Value::U32(nlink)),
            ("uid", Value::U32(n.uid)),
            ("gid", Value::U32(n.gid)),
            ("size", Value::U32(size)),
            ("blocksize", Value::U32(BLOCK_SIZE)),
            ("rdev", Value::U32(rdev)),
            ("blocks", Value::U32(size.div_ceil(512))),
            ("fsid", Value::U32(FSID)),
            ("fileid", Value::U32(id as u32)),
            ("atime", time(n.atime)),
            ("mtime", time(n.mtime)),
            ("ctime", time(n.ctime)),
        ])
    }

    /// The `diropok` arm of `diropres` (RFC 1094 sec. 2.3.11).
    fn found(&self, id: u64) -> Answer {
        Ok(("diropok", record([("file", Value::Fixed(handle(id).to_vec())), ("attributes", self.attrs(id))])))
    }

    /// The directory and the name of the `diropargs` at `at` (RFC 1094
    /// sec. 2.3.10).
    fn dirop<'c>(&self, call: &'c Call, at: &str) -> Result<(u64, &'c [u8]), Refusal> {
        let dir = self.id(call.bytes(&under(at, "dir")))?;
        let name = call.bytes(&under(at, "name"));
        self.entries(dir)?;
        match self.behaviour.refused_name {
            Some((refused, status)) if refused == name => Err(status),
            _ => Ok((dir, name)),
        }
    }

    /// What `name` is in `dir`. `.` and `..` are the names a UNIX server has
    /// in every directory (RFC 1094 sec. 3.2 on `..`).
    fn child(&self, dir: u64, name: &[u8]) -> Result<u64, Refusal> {
        let entries = self.entries(dir)?;
        match name {
            b"." => Ok(dir),
            b".." => Ok(self.node(dir).parent),
            _ => entries.get(name).copied().ok_or("NFSERR_NOENT"),
        }
    }

    /// Refuse a name that is taken.
    fn free(&self, dir: u64, name: &[u8]) -> Result<(), Refusal> {
        match self.child(dir, name) {
            Ok(_) => Err("NFSERR_EXIST"),
            Err("NFSERR_NOENT") => Ok(()),
            Err(other) => Err(other),
        }
    }

    /// An entry that can be taken out of its directory, which `.` and `..`
    /// cannot. The RFC names no status for trying; this server says
    /// `NFSERR_ACCES`.
    fn removable(&self, dir: u64, name: &[u8]) -> Result<u64, Refusal> {
        if matches!(name, b"." | b"..") { Err("NFSERR_ACCES") } else { self.child(dir, name) }
    }

    fn add(&mut self, dir: u64, name: &[u8], kind: Kind, mode: u32) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let now = self.now();
        self.nodes.insert(id, Node { kind, parent: dir, mode, uid: OWNER.0, gid: OWNER.1, nlink: 1, atime: now, mtime: now, ctime: now });
        self.entries_mut(dir).insert(name.to_vec(), id);
        self.modified(dir, now);
        id
    }

    fn modified(&mut self, id: u64, now: Time) {
        let node = self.node_mut(id);
        node.mtime = now;
        node.ctime = now;
    }

    /// Take `name`, which is `id`, out of `dir`. The object goes with its
    /// last name.
    fn unlink(&mut self, dir: u64, name: &[u8], id: u64) {
        let now = self.now();
        self.entries_mut(dir).remove(name);
        let node = self.node_mut(id);
        node.nlink -= 1;
        node.ctime = now;
        if node.nlink == 0 {
            self.nodes.remove(&id);
        }
        self.modified(dir, now);
    }

    /// Apply the `sattr` at `at` (RFC 1094 sec. 2.3.6): "a value of -1
    /// indicates a field that should be ignored". A time is ignored when
    /// both of its words are -1. Only what is set changes, and `ctime` with
    /// it; a refused change leaves everything as it was.
    fn apply(&mut self, id: u64, call: &Call, at: &str) -> Result<(), Refusal> {
        let word = |name: &str| Some(call.u32(&under(at, name))).filter(|value| *value != IGNORED);
        let time = |name: &str| Some((call.u32(&under(at, &format!("{name}.seconds"))), call.u32(&under(at, &format!("{name}.useconds"))))).filter(|time| *time != (IGNORED, IGNORED));
        let (mode, uid, gid, size, atime, mtime) = (word("mode"), word("uid"), word("gid"), word("size"), time("atime"), time("mtime"));
        if [mode, uid, gid, size].iter().all(Option::is_none) && atime.is_none() && mtime.is_none() {
            return Ok(());
        }
        if size.is_some_and(|size| size as usize > MAX_FILE) && matches!(self.node(id).kind, Kind::File(_)) {
            return Err("NFSERR_FBIG");
        }
        let now = self.now();
        let node = self.node_mut(id);
        // The permission bits only: the type is not SETATTR's to change.
        node.mode = mode.map_or(node.mode, |mode| mode & 0o7777);
        node.uid = uid.unwrap_or(node.uid);
        node.gid = gid.unwrap_or(node.gid);
        if let (Some(size), Kind::File(data)) = (size, &mut node.kind) {
            data.resize(size as usize, 0);
        }
        node.atime = atime.unwrap_or(node.atime);
        node.mtime = mtime.unwrap_or(node.mtime);
        // RFC 1094 has no way to ask for the server's own clock. The
        // convention the crate's `Timeval::server_time` documents is an
        // `mtime` with a `useconds` of 1,000,000, read as "set both times to
        // now".
        if mtime.is_some_and(|(_, useconds)| useconds == 1_000_000) {
            node.atime = now;
            node.mtime = now;
        }
        node.ctime = now;
        Ok(())
    }

    fn dispatch(&mut self, call: &Call) -> Reply {
        match call.name {
            "NULL" | "WRITECACHE" => Reply::Void,
            "ROOT" if self.root_reply.is_empty() => Reply::Void,
            "ROOT" => Reply::OutsideTheRfc(self.root_reply.clone()),
            "GETATTR" => union(self.getattr(call)),
            "SETATTR" => union(self.setattr(call)),
            "LOOKUP" => union(self.lookup(call)),
            "READLINK" => union(self.readlink(call)),
            "READ" => union(self.read(call)),
            "WRITE" => union(self.write(call)),
            "CREATE" => union(self.create(call)),
            "REMOVE" => bare(self.remove(call)),
            "RENAME" => bare(self.rename(call)),
            "LINK" => bare(self.link(call)),
            "SYMLINK" => bare(self.symlink(call)),
            "MKDIR" => union(self.mkdir(call)),
            "RMDIR" => bare(self.rmdir(call)),
            "READDIR" => union(self.readdir(call)),
            "STATFS" => union(self.statfs(call)),
            other => panic!("NFSPROC_{other} is not served"),
        }
    }

    fn getattr(&self, call: &Call) -> Answer {
        let id = self.id(call.bytes(""))?;
        Ok(("attributes", self.attrs(id)))
    }

    fn setattr(&mut self, call: &Call) -> Answer {
        let id = self.id(call.bytes("file"))?;
        self.apply(id, call, "attributes")?;
        Ok(("attributes", self.attrs(id)))
    }

    fn lookup(&self, call: &Call) -> Answer {
        let (dir, name) = self.dirop(call, "")?;
        self.found(self.child(dir, name)?)
    }

    fn readlink(&self, call: &Call) -> Answer {
        match &self.node(self.id(call.bytes(""))?).kind {
            Kind::Symlink(target) => Ok(("data", Value::Var(target.clone()))),
            // The RFC names no status for an object that is not a symbolic
            // link. Of those it has, this server answers `NFSERR_NXIO`.
            _ => Err("NFSERR_NXIO"),
        }
    }

    /// The status for READ or WRITE of what is not a regular file:
    /// `NFSERR_ISDIR` is "a directory in a non-directory operation" (RFC
    /// 1094 sec. 2.3.1), and for the rest the RFC names none.
    const fn not_a_file(kind: &Kind) -> Refusal {
        if matches!(kind, Kind::Dir(_)) { "NFSERR_ISDIR" } else { "NFSERR_NXIO" }
    }

    /// RFC 1094 sec. 2.2.7: "up to 'count' bytes" from `offset`, and the
    /// attributes. `MAXDATA` is the most a reply holds (sec. 3.5).
    fn read(&self, call: &Call) -> Answer {
        let id = self.id(call.bytes("file"))?;
        let offset = call.u32("offset") as usize;
        let most = (call.u32("count") as usize).min(self.behaviour.max_read).min(size("MAXDATA"));
        let data = match &self.node(id).kind {
            Kind::File(data) => {
                let start = offset.min(data.len());
                data[start..(start + most).min(data.len())].to_vec()
            },
            Kind::Pattern(length) => {
                let start = offset.min(*length as usize);
                let phase = start % PATTERN_PERIOD;
                pattern_run()[phase..phase + most.min(*length as usize - start)].to_vec()
            },
            other => return Err(Self::not_a_file(other)),
        };
        Ok(("readok", record([("attributes", self.attrs(id)), ("data", Value::Var(data))])))
    }

    /// RFC 1094 sec. 2.2.9: the data at `offset`, and the attributes after.
    /// `beginoffset` and `totalcount` "are ignored".
    fn write(&mut self, call: &Call) -> Answer {
        let id = self.id(call.bytes("file"))?;
        let (offset, data) = (call.u32("offset") as usize, call.bytes("data"));
        let now = self.now();
        let node = self.node_mut(id);
        let Kind::File(file) = &mut node.kind else {
            return Err(Self::not_a_file(&node.kind));
        };
        let end = offset + data.len();
        if end > MAX_FILE {
            return Err("NFSERR_FBIG");
        }
        // A write of no bytes writes nothing, wherever it is aimed.
        if !data.is_empty() {
            if file.len() < end {
                file.resize(end, 0);
            }
            file[offset..end].copy_from_slice(data);
            node.mtime = now;
            node.ctime = now;
        }
        Ok(("attributes", self.attrs(id)))
    }

    /// RFC 1094 sec. 2.2.10. The procedure has no "only if it is not already
    /// there" (the section's own note), so a regular file that is there is
    /// not an error: it is the answer, with the attributes applied to it.
    fn create(&mut self, call: &Call) -> Answer {
        let (dir, name) = self.dirop(call, "where")?;
        let id = match self.child(dir, name) {
            Ok(id) if matches!(self.node(id).kind, Kind::File(_)) => id,
            Ok(_) => return Err("NFSERR_EXIST"),
            Err("NFSERR_NOENT") => self.add(dir, name, Kind::File(Vec::new()), 0o644),
            Err(other) => return Err(other),
        };
        self.apply(id, call, "attributes")?;
        self.found(id)
    }

    fn remove(&mut self, call: &Call) -> Result<(), Refusal> {
        let (dir, name) = self.dirop(call, "")?;
        let id = self.child(dir, name)?;
        if matches!(self.node(id).kind, Kind::Dir(_)) {
            return Err("NFSERR_ISDIR");
        }
        self.unlink(dir, name, id);
        Ok(())
    }

    /// RFC 1094 sec. 2.2.12. What becomes of a `to` that is taken is not in
    /// the RFC. A UNIX server replaces it; this one refuses, which is all
    /// the tests need of it.
    fn rename(&mut self, call: &Call) -> Result<(), Refusal> {
        let (from_dir, from) = self.dirop(call, "from")?;
        let (to_dir, to) = self.dirop(call, "to")?;
        let id = self.removable(from_dir, from)?;
        self.free(to_dir, to)?;
        let now = self.now();
        self.entries_mut(from_dir).remove(from);
        self.entries_mut(to_dir).insert(to.to_vec(), id);
        self.node_mut(id).parent = to_dir;
        self.modified(from_dir, now);
        self.modified(to_dir, now);
        Ok(())
    }

    /// RFC 1094 sec. 2.2.13: another name for the file, whose `nlink` is
    /// then "one greater than the value before the link".
    fn link(&mut self, call: &Call) -> Result<(), Refusal> {
        let id = self.id(call.bytes("from"))?;
        let (dir, name) = self.dirop(call, "to")?;
        if matches!(self.node(id).kind, Kind::Dir(_)) {
            return Err("NFSERR_ISDIR");
        }
        self.free(dir, name)?;
        let now = self.now();
        self.entries_mut(dir).insert(name.to_vec(), id);
        let node = self.node_mut(id);
        node.nlink += 1;
        node.ctime = now;
        self.modified(dir, now);
        Ok(())
    }

    /// RFC 1094 sec. 2.2.14: `to` "is not interpreted by the server, only
    /// stored", and "on UNIX servers the attributes are never used, since
    /// symbolic links always have mode 0777".
    fn symlink(&mut self, call: &Call) -> Result<(), Refusal> {
        let (dir, name) = self.dirop(call, "from")?;
        self.free(dir, name)?;
        self.add(dir, name, Kind::Symlink(call.bytes("to").to_vec()), 0o777);
        Ok(())
    }

    fn mkdir(&mut self, call: &Call) -> Answer {
        let (dir, name) = self.dirop(call, "where")?;
        self.free(dir, name)?;
        let id = self.add(dir, name, Kind::Dir(BTreeMap::new()), 0o755);
        self.apply(id, call, "attributes")?;
        self.found(id)
    }

    /// RFC 1094 sec. 2.2.16: "the existing empty directory".
    fn rmdir(&mut self, call: &Call) -> Result<(), Refusal> {
        let (dir, name) = self.dirop(call, "")?;
        let id = self.removable(dir, name)?;
        if !self.entries(id)?.is_empty() {
            return Err("NFSERR_NOTEMPTY");
        }
        self.unlink(dir, name, id);
        Ok(())
    }

    /// RFC 1094 sec. 2.2.17: entries from the point the cookie stands for,
    /// each with the cookie that continues after it, and `eof` when no more
    /// follow. `.` and `..` come first, as a UNIX server lists them.
    fn readdir(&self, call: &Call) -> Answer {
        let dir = self.id(call.bytes("dir"))?;
        let mut all = vec![(b".".to_vec(), dir), (b"..".to_vec(), self.node(dir).parent)];
        all.extend(self.entries(dir)?.iter().map(|(name, id)| (name.clone(), *id)));
        let after = position(call.bytes("cookie"));
        let odd = self.behaviour.odd_page.and_then(|(at, odd)| (at == after).then_some(odd));
        if let Some(OddPage::Refused(status)) = odd {
            return Err(status);
        }
        let limit = if matches!(odd, Some(OddPage::Empty)) { 0 } else { self.behaviour.page };
        // Beside its entries the reply holds the status, the word that ends
        // the list, and `eof`.
        let mut bytes = 12;
        let mut page = Vec::new();
        for (index, (name, id)) in all.iter().enumerate().skip(after).take(limit) {
            // An entry is the word that says it is there, its fileid, its
            // name counted and padded, and its cookie.
            bytes += 16 + name.len().next_multiple_of(4);
            if bytes > call.u32("count") as usize {
                break;
            }
            let next = if matches!(odd, Some(OddPage::Stuck)) { call.bytes("cookie").to_vec() } else { cookie(index + 1) };
            page.push((*id, name.clone(), next));
        }
        let eof = !self.behaviour.never_eof && after + page.len() >= all.len();
        // `entry *entries`: each entry holds the next, and the last holds
        // none.
        let entries = page.into_iter().rev().fold(Value::Opt(None), |next, (id, name, cookie)| Value::Opt(Some(Box::new(record([("fileid", Value::U32(id as u32)), ("name", Value::Var(name)), ("cookie", Value::Fixed(cookie)), ("nextentry", next)])))));
        Ok(("readdirok", record([("entries", entries), ("eof", Value::Bool(eof))])))
    }

    fn statfs(&self, call: &Call) -> Answer {
        self.id(call.bytes(""))?;
        let [tsize, bsize, blocks, bfree, bavail] = STATFS.map(Value::U32);
        Ok(("info", record([("tsize", tsize), ("bsize", bsize), ("blocks", blocks), ("bfree", bfree), ("bavail", bavail)])))
    }
}
