//! The mock server's state and its COMPOUND processing: clients, sessions,
//! state-owners and the NFSv4.0 operations. The pNFS, NFSv4.2 and extended
//! attribute operations are in `ext`.

#[path = "ext.rs"]
mod ext;

use std::collections::HashMap;

use super::fs::{Fs, Kind, Node, ROOT};
use super::k;
use super::xdr::{Args, Op, R, W, bit_numbers, bits};
use crate::oracle::spec;

/// What a connection reaches: the metadata server, or one of its pNFS data
/// servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Mds,
    Ds(u8),
}

/// An operation's result: the body of its `NFS4_OK` arm, or a status and
/// the body of that status's arm (empty for most).
pub(super) type OpRes = Result<Vec<u8>, (u32, Vec<u8>)>;

pub(super) fn fail<T>(status: &str) -> Result<T, (u32, Vec<u8>)> {
    Err((k(status), Vec::new()))
}

/// Which delegation the server hands out with an open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delegate {
    Never,
    Read,
    Write,
}

/// Behaviour a test can change.
#[derive(Debug, Clone)]
pub struct Knobs {
    /// NFSv4.0: ask for `OPEN_CONFIRM` on an open-owner's first open.
    pub require_confirm: bool,
    /// The delegation to grant with an open, when the client can be called
    /// back.
    pub delegate: Delegate,
    /// The server is in its grace period: only reclaims are allowed.
    pub grace: bool,
    /// Most bytes one READ returns.
    pub max_read: usize,
    /// Most bytes one WRITE accepts.
    pub max_write: usize,
    /// Entries per READDIR reply.
    pub readdir_page: usize,
    /// Most slots a session is given.
    pub slots: u32,
    /// Refuse a retransmission whose request differs from the original
    /// (`NFS4ERR_SEQ_FALSE_RETRY`), as the RFC permits but does not require.
    pub detect_false_retry: bool,
    /// `SEQ4_STATUS_*` bits to set in the next SEQUENCE reply.
    pub sequence_flags: u32,
    /// Hand out layouts.
    pub layouts: bool,
    /// The file layout says COMMIT goes to the metadata server.
    pub commit_through_mds: bool,
    /// LAYOUTGET says the layout must be returned on close.
    pub return_on_close: bool,
    /// Data servers to pad the file layout's device address with, to make
    /// it larger than a small GETDEVICEINFO `maxcount`.
    pub device_padding: usize,
    /// Support GETDEVICELIST (RFC 5661; dropped by RFC 8881).
    pub getdevicelist: bool,
    /// Grant directory delegations.
    pub dir_delegations: bool,
    /// Run COPY in the background.
    pub async_copy: bool,
    /// SEEK for data past the last data fails with `NFS4ERR_NXIO`, as Linux
    /// does, instead of reporting end-of-file.
    pub seek_nxio: bool,
    /// Make an operation fail: its name, the status, and how many times.
    pub failures: Vec<(String, u32, u32)>,
}

impl Default for Knobs {
    fn default() -> Self {
        Self {
            require_confirm: true,
            delegate: Delegate::Never,
            grace: false,
            max_read: 1 << 20,
            max_write: 1 << 20,
            readdir_page: 64,
            slots: 8,
            detect_false_retry: true,
            sequence_flags: 0,
            layouts: false,
            commit_through_mds: false,
            return_on_close: false,
            device_padding: 0,
            getdevicelist: false,
            dir_delegations: false,
            async_copy: false,
            seek_nxio: true,
            failures: Vec::new(),
        }
    }
}

/// A byte-range lock: `(offset, length, nfs_lock_type4)`.
pub type Range = (u64, u64, u32);

/// What a stateid stands for.
#[derive(Debug, Clone)]
pub enum StateKind {
    Open {
        node: u64,
        clientid: u64,
        owner: Vec<u8>,
        access: u32,
        deny: u32,
        confirmed: bool,
    },
    Lock {
        node: u64,
        clientid: u64,
        owner: Vec<u8>,
        ranges: Vec<Range>,
    },
    Deleg {
        node: u64,
        clientid: u64,
        write: bool,
        recalled: bool,
        revoked: bool,
    },
    DirDeleg {
        node: u64,
        clientid: u64,
    },
    /// A layout, and the size the metadata server last knew the file to
    /// have: what the data servers were written since, it learns only from
    /// LAYOUTCOMMIT.
    Layout {
        node: u64,
        clientid: u64,
        known_size: u64,
    },
    /// A background COPY: where it writes, how much, and whether it is done.
    Copy {
        session: [u8; 16],
        src: u64,
        dst: u64,
        src_offset: u64,
        dst_offset: u64,
        count: u64,
        done: bool,
    },
    /// What COPY_NOTIFY handed out for a copy between servers.
    CopyNotify {
        node: u64,
    },
}

#[derive(Debug, Clone)]
pub struct StateEntry {
    pub seqid: u32,
    pub kind: StateKind,
}

#[derive(Debug, Clone)]
pub struct Client40 {
    pub name: Vec<u8>,
    pub confirm: [u8; 8],
    pub confirmed: bool,
    pub cb_program: u32,
    pub cb_addr: String,
    pub cb_ident: u32,
}

#[derive(Debug, Clone)]
pub struct Client41 {
    pub owner: Vec<u8>,
    pub verifier: Vec<u8>,
    /// The sequence the client's next CREATE_SESSION must carry.
    pub next_cs_seq: u32,
    pub confirmed: bool,
    pub reclaim_done: bool,
    /// The last CREATE_SESSION's sequence and reply, for a retransmission.
    cs_cache: Option<(u32, Vec<u8>)>,
    /// `spa_how` the client asked for.
    pub state_protect: u32,
    /// The SSV, for a client that asked for `SP4_SSV`.
    pub ssv: Option<MockSsv>,
}

/// The server's copy of a client's SSV (RFC 8881 sec. 2.10.9).
#[derive(Debug, Clone)]
pub struct MockSsv {
    /// The last octet of the hash's OID under 2.16.840.1.101.3.4.2: 1 is
    /// SHA-256, 2 SHA-384, 3 SHA-512, 4 SHA-224 (RFC 4055 sec. 2.1).
    hash: u8,
    /// Bytes of key the negotiated cipher takes; subkeys are cut to it.
    key_len: usize,
    pub value: Vec<u8>,
}

impl MockSsv {
    /// HMAC (RFC 2104) with the negotiated hash, written out here so that
    /// the server's arithmetic owes nothing to the client's.
    fn hmac(&self, key: &[u8], text: &[u8]) -> Vec<u8> {
        use sha2::Digest;
        fn hash<D: Digest>(a: &[u8], b: &[u8]) -> Vec<u8> {
            D::new().chain_update(a).chain_update(b).finalize().to_vec()
        }
        let (block, digest): (usize, fn(&[u8], &[u8]) -> Vec<u8>) = match self.hash {
            1 => (64, hash::<sha2::Sha256>),
            2 => (128, hash::<sha2::Sha384>),
            3 => (128, hash::<sha2::Sha512>),
            _ => (64, hash::<sha2::Sha224>),
        };
        let mut k = if key.len() > block { digest(key, &[]) } else { key.to_vec() };
        k.resize(block, 0);
        let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
        let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
        digest(&opad, &digest(&ipad, text))
    }

    /// The MIC over `text` with subkey number `which` of the SSV as it is.
    fn digest(&self, which: u32, text: &[u8]) -> Vec<u8> {
        let mut subkey = self.hmac(&self.value, &which.to_be_bytes());
        subkey.truncate(self.key_len);
        self.hmac(&subkey, text)
    }
}

#[derive(Debug, Clone, Default)]
pub struct Slot {
    pub seqid: u32,
    /// The whole reply, when the client asked for it to be kept.
    cached: Option<Vec<u8>>,
    /// A hash of the request, to tell a retransmission from a new request
    /// wrongly sent under an old sequence ID.
    request: u64,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub clientid: u64,
    pub slots: Vec<Slot>,
    pub target_highest_slotid: u32,
    pub minor: u32,
    /// The connection callbacks go out on.
    pub back_conn: Option<usize>,
    pub cb_program: u32,
    /// The sequence ID of the last CB_SEQUENCE sent.
    pub cb_sequence: u32,
}

/// One COMPOUND the server ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compound {
    pub minor: u32,
    pub ops: Vec<String>,
    pub status: u32,
    /// The reply came from the session's reply cache.
    pub replayed: bool,
}

/// Everything the server knows.
#[derive(Debug)]
pub struct State {
    pub fs: Fs,
    pub knobs: Knobs,
    /// Malformed input from the client, and malformed output from the mock.
    pub violations: Vec<String>,
    /// Every COMPOUND run, in order.
    pub log: Vec<Compound>,
    /// The `maxcount` of every READDIR run, in order.
    pub readdir_maxcounts: Vec<u32>,
    /// The client's replies to callbacks.
    pub cb_replies: Vec<Args>,
    /// What the client reported with LAYOUTERROR, LAYOUTSTATS, LAYOUT_WCC
    /// and layout-type bodies in LAYOUTRETURN and LAYOUTCOMMIT.
    pub reports: Vec<String>,
    pub clients40: HashMap<u64, Client40>,
    pub clients41: HashMap<u64, Client41>,
    pub sessions: HashMap<[u8; 16], Session>,
    /// NFSv4.0 open-owners: the last seqid each used.
    pub owners: HashMap<(u64, Vec<u8>), u32>,
    /// NFSv4.0 lock-owners, likewise.
    pub lock_owners: HashMap<(u64, Vec<u8>), u32>,
    pub states: HashMap<[u8; 12], StateEntry>,
    next_id: u64,
    pub write_verf: [u8; 8],
}

/// What a COMPOUND carries from one operation to the next.
pub(super) struct Ctx {
    pub conn: usize,
    pub role: Role,
    pub minor: u32,
    pub cfh: Option<u64>,
    pub sfh: Option<u64>,
    pub session: Option<[u8; 16]>,
    pub clientid: Option<u64>,
    /// The stateid the last operation produced, for the "current stateid"
    /// (RFC 8881 sec. 16.2.3.1.2).
    pub current_stateid: Option<(u32, [u8; 12])>,
    /// The COMPOUND's SEQUENCE: its arguments and its result as encoded,
    /// which SET_SSV's digests cover.
    pub sequence: Option<(Vec<u8>, Vec<u8>)>,
}

/// How SEQUENCE came out.
enum Seq {
    /// A new request on `slot`.
    New {
        body: Vec<u8>,
        slot: ([u8; 16], usize, bool),
    },
    /// A retransmission whose reply was kept.
    Replay(Vec<u8>),
    /// A retransmission whose reply was not kept.
    Uncached(Vec<u8>),
    Failed(u32),
}

const ANONYMOUS: (u32, [u8; 12]) = (0, [0; 12]);
const BYPASS: (u32, [u8; 12]) = (u32::MAX, [0xFF; 12]);
const CURRENT: (u32, [u8; 12]) = (1, [0; 12]);

/// The attributes the server supports, by number (RFC 7530 sec. 5.8).
const SUPPORTED_ATTRS: [u32; 19] = [0, 1, 3, 4, 8, 10, 19, 20, 30, 31, 33, 35, 36, 37, 41, 45, 47, 52, 53];

fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3))
}

/// The lowest minor version that has operation `opnum`, or `None` for a
/// number that is no operation.
fn min_minor(opnum: u32) -> Option<u32> {
    match opnum {
        3..=39 => Some(0),
        40..=58 => Some(1),
        59..=75 | 77 => Some(2),
        _ => None,
    }
}

impl State {
    pub fn new(fs: Fs) -> Self {
        Self {
            fs,
            knobs: Knobs::default(),
            violations: Vec::new(),
            log: Vec::new(),
            readdir_maxcounts: Vec::new(),
            cb_replies: Vec::new(),
            reports: Vec::new(),
            clients40: HashMap::new(),
            clients41: HashMap::new(),
            sessions: HashMap::new(),
            owners: HashMap::new(),
            lock_owners: HashMap::new(),
            states: HashMap::new(),
            next_id: 0x100,
            write_verf: *b"wrverf01",
        }
    }

    pub(super) fn fresh(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// Forget every session, as a server that lost them would.
    pub fn drop_sessions(&mut self) {
        self.sessions.clear();
    }

    /// Restart: every client, session and stateid is gone, the write
    /// verifier changes, and the server is in its grace period.
    pub fn restart(&mut self) {
        self.clients40.clear();
        self.clients41.clear();
        self.sessions.clear();
        self.owners.clear();
        self.lock_owners.clear();
        self.states.clear();
        self.write_verf = *b"wrverf02";
        self.knobs.grace = true;
    }

    /// The names of the operations of every COMPOUND run, for assertions.
    pub fn ops_seen(&self) -> Vec<Vec<&str>> {
        self.log.iter().map(|c| c.ops.iter().map(|s| s.trim_start_matches("OP_")).collect()).collect()
    }

    /// The stateids of one kind the server holds.
    pub fn count_states(&self, want: fn(&StateKind) -> bool) -> usize {
        self.states.values().filter(|s| want(&s.kind)).count()
    }

    // -----------------------------------------------------------------------
    // Filehandles
    // -----------------------------------------------------------------------

    /// The filehandle the metadata server gives for a node.
    pub fn mds_fh(id: u64) -> Vec<u8> {
        [b"MDS\0".as_slice(), &id.to_be_bytes()].concat()
    }

    /// The filehandle data server `index` knows a node by.
    pub fn ds_fh(index: u8, id: u64) -> Vec<u8> {
        [[b'D', b'S', index, 0].as_slice(), &id.to_be_bytes()].concat()
    }

    fn fh_for(role: Role, id: u64) -> Vec<u8> {
        match role {
            Role::Mds => Self::mds_fh(id),
            Role::Ds(index) => Self::ds_fh(index, id),
        }
    }

    fn node_of(&self, role: Role, fh: &[u8]) -> Result<u64, (u32, Vec<u8>)> {
        // Four bytes saying whose handle it is, then the node number.
        let Some((tag, rest)) = fh.split_first_chunk::<4>() else {
            return fail("NFS4ERR_BADHANDLE");
        };
        let Ok(id) = <[u8; 8]>::try_from(rest) else {
            return fail("NFS4ERR_BADHANDLE");
        };
        // A handle from the other kind of server is not this one's.
        let mine = match role {
            Role::Mds => tag == b"MDS\0",
            Role::Ds(index) => *tag == [b'D', b'S', index, 0],
        };
        if !mine {
            return fail("NFS4ERR_BADHANDLE");
        }
        let id = u64::from_be_bytes(id);
        if self.fs.node(id).is_some() { Ok(id) } else { fail("NFS4ERR_STALE") }
    }

    pub(super) fn cur(&self, ctx: &Ctx) -> Result<&Node, (u32, Vec<u8>)> {
        let Some(id) = ctx.cfh else {
            return fail("NFS4ERR_NOFILEHANDLE");
        };
        self.fs.node(id).ok_or((k("NFS4ERR_STALE"), Vec::new()))
    }

    pub(super) fn cur_file(&self, ctx: &Ctx) -> Result<u64, (u32, Vec<u8>)> {
        let node = self.cur(ctx)?;
        match node.kind {
            Kind::File { .. } => Ok(node.id),
            Kind::Dir(_) => fail("NFS4ERR_ISDIR"),
            Kind::Symlink(_) if ctx.minor == 0 => fail("NFS4ERR_INVAL"),
            _ if ctx.minor == 0 => fail("NFS4ERR_INVAL"),
            Kind::Symlink(_) => fail("NFS4ERR_SYMLINK"),
            Kind::Special(..) => fail("NFS4ERR_WRONG_TYPE"),
        }
    }

    fn cur_dir(&self, ctx: &Ctx) -> Result<u64, (u32, Vec<u8>)> {
        let node = self.cur(ctx)?;
        if node.is_dir() { Ok(node.id) } else { fail("NFS4ERR_NOTDIR") }
    }

    // -----------------------------------------------------------------------
    // COMPOUND
    // -----------------------------------------------------------------------

    /// Run one COMPOUND and return its encoded reply, or why the arguments
    /// are not valid XDR.
    pub fn compound(&mut self, conn: usize, role: Role, request: &[u8]) -> Result<Vec<u8>, String> {
        let args = Args::decode("COMPOUND4args", request)?;
        let tag = args.bytes("tag");
        let minor = args.u32("minorversion");
        let count = args.count("argarray");
        let mut ctx = Ctx { conn, role, minor, cfh: None, sfh: None, session: None, clientid: None, current_stateid: None, sequence: None };
        let mut results: Vec<(u32, u32, Vec<u8>)> = Vec::new();
        let mut names = Vec::new();
        let mut slot = None;
        let mut uncached_retry = false;

        if minor > 2 {
            return Ok(self.finish(&tag, minor, names, &[], Some(k("NFS4ERR_MINOR_VERS_MISMATCH"))));
        }
        for i in 0..count {
            let op = args.op("argarray", "argop", i);
            let known = min_minor(op.opnum).filter(|m| *m <= minor);
            let name = known.and_then(|_| spec().enum_name("nfs_opnum4", i64::from(op.opnum))).unwrap_or_else(|| "OP_ILLEGAL".into());
            names.push(name.clone());
            if uncached_retry {
                // The request was run before and its reply not kept: say so
                // in place of running it again (RFC 8881 sec. 2.10.6.1.3).
                results.push((op.opnum, k("NFS4ERR_RETRY_UNCACHED_REP"), Vec::new()));
                break;
            }
            let outcome = if name == "OP_ILLEGAL" {
                fail("NFS4ERR_OP_ILLEGAL")
            } else if let Some(status) = Self::misplaced(&ctx, &name, i, count) {
                Err((status, Vec::new()))
            } else if name == "OP_SEQUENCE" {
                match self.sequence(&mut ctx, &op, request) {
                    Seq::New { body, slot: taken } => {
                        slot = Some(taken);
                        Ok(body)
                    },
                    Seq::Replay(reply) => {
                        self.log.push(Compound { minor, ops: names, status: 0, replayed: true });
                        return Ok(reply);
                    },
                    Seq::Uncached(body) => {
                        uncached_retry = true;
                        Ok(body)
                    },
                    Seq::Failed(status) => Err((status, Vec::new())),
                }
            } else if let Some(status) = self.injected_failure(&name) {
                Err((status, Self::error_body(&name)))
            } else {
                self.dispatch(&mut ctx, &name, &op)
            };
            let resop = if name == "OP_ILLEGAL" { k("OP_ILLEGAL") } else { op.opnum };
            match outcome {
                Ok(body) => results.push((resop, 0, body)),
                Err((status, body)) => {
                    results.push((resop, status, body));
                    break;
                },
            }
        }
        let reply = self.finish(&tag, minor, names, &results, None);
        if let Some((session, index, cachethis)) = slot
            && let Some(slot) = self.sessions.get_mut(&session).and_then(|s| s.slots.get_mut(index))
        {
            slot.cached = cachethis.then(|| reply.clone());
        }
        Ok(reply)
    }

    /// Encode the reply, check it against the RFC, and log the COMPOUND.
    fn finish(&mut self, tag: &[u8], minor: u32, names: Vec<String>, results: &[(u32, u32, Vec<u8>)], status: Option<u32>) -> Vec<u8> {
        let status = status.unwrap_or_else(|| results.last().map_or(0, |r| r.1));
        let mut reply = W::new().u32(status).opaque(tag).u32(results.len() as u32);
        for (resop, op_status, body) in results {
            reply = reply.u32(*resop).u32(*op_status).raw(body);
        }
        let reply = reply.done();
        if let Err(e) = Args::decode("COMPOUND4res", &reply) {
            self.violations.push(format!("the mock built a malformed reply to {names:?}: {e}"));
        }
        self.log.push(Compound { minor, ops: names, status, replayed: false });
        reply
    }

    /// The rules about where an operation may stand (RFC 8881 sec. 2.10.6,
    /// 15.1.1.3, 18.35.3): the status for breaking one, if this does.
    fn misplaced(ctx: &Ctx, name: &str, index: usize, count: usize) -> Option<u32> {
        if ctx.minor == 0 {
            return None;
        }
        // The operations sessions replaced.
        if matches!(name, "OP_SETCLIENTID" | "OP_SETCLIENTID_CONFIRM" | "OP_RENEW" | "OP_OPEN_CONFIRM" | "OP_RELEASE_LOCKOWNER") {
            return Some(k("NFS4ERR_NOTSUPP"));
        }
        if name == "OP_SEQUENCE" {
            return (index != 0).then(|| k("NFS4ERR_SEQUENCE_POS"));
        }
        if index != 0 {
            return None;
        }
        // Without SEQUENCE in front, only the operations that set a session
        // up or tear it down may run, and each only by itself.
        let sessionless = matches!(name, "OP_EXCHANGE_ID" | "OP_CREATE_SESSION" | "OP_DESTROY_SESSION" | "OP_BIND_CONN_TO_SESSION" | "OP_DESTROY_CLIENTID");
        match (sessionless, count) {
            (true, 1) => None,
            (true, _) => Some(k("NFS4ERR_NOT_ONLY_OP")),
            (false, _) => Some(k("NFS4ERR_OP_NOT_IN_SESSION")),
        }
    }

    fn injected_failure(&mut self, name: &str) -> Option<u32> {
        let entry = self.knobs.failures.iter_mut().find(|(op, _, left)| op == name && *left > 0)?;
        entry.2 -= 1;
        Some(entry.1)
    }

    /// The body an operation's error arm needs even when the failure was
    /// injected: only SETATTR has one for every status.
    fn error_body(name: &str) -> Vec<u8> {
        if name == "OP_SETATTR" { W::new().bitmap(&[]).done() } else { Vec::new() }
    }

    fn sequence(&mut self, ctx: &mut Ctx, op: &Op<'_>, request: &[u8]) -> Seq {
        let sessionid: [u8; 16] = op.fixed("sa_sessionid");
        let (sequence, slotid) = (op.u32("sa_sequenceid"), op.u32("sa_slotid"));
        let detect = self.knobs.detect_false_retry;
        let flags = std::mem::take(&mut self.knobs.sequence_flags);
        let Some(session) = self.sessions.get_mut(&sessionid) else {
            self.knobs.sequence_flags = flags;
            return Seq::Failed(k("NFS4ERR_BADSESSION"));
        };
        let highest = session.slots.len() as u32 - 1;
        let target = session.target_highest_slotid.min(highest);
        let clientid = session.clientid;
        let Some(slot) = session.slots.get_mut(slotid as usize) else {
            return Seq::Failed(k("NFS4ERR_BADSLOT"));
        };
        let body = W::new().raw(&sessionid).u32(sequence).u32(slotid).u32(highest).u32(target).u32(flags).done();
        let hash = fnv(request);
        if sequence == slot.seqid {
            if detect && slot.request != hash {
                return Seq::Failed(k("NFS4ERR_SEQ_FALSE_RETRY"));
            }
            return slot.cached.clone().map_or(Seq::Uncached(body), Seq::Replay);
        }
        if sequence != slot.seqid.wrapping_add(1) {
            return Seq::Failed(k("NFS4ERR_SEQ_MISORDERED"));
        }
        slot.seqid = sequence;
        slot.request = hash;
        slot.cached = None;
        ctx.session = Some(sessionid);
        ctx.clientid = Some(clientid);
        // SEQUENCE4args, and SEQUENCE4res with its NFS4_OK in front.
        let seq_args = W::new().raw(&sessionid).u32(sequence).u32(slotid).u32(op.u32("sa_highest_slotid")).bool(op.bool("sa_cachethis")).done();
        ctx.sequence = Some((seq_args, W::new().u32(0).raw(&body).done()));
        Seq::New { body, slot: (sessionid, slotid as usize, op.bool("sa_cachethis")) }
    }

    fn dispatch(&mut self, ctx: &mut Ctx, name: &str, op: &Op<'_>) -> OpRes {
        // A data server does I/O and the session operations, nothing else
        // (RFC 8881 sec. 13.6).
        if matches!(ctx.role, Role::Ds(_)) && !matches!(name, "OP_EXCHANGE_ID" | "OP_CREATE_SESSION" | "OP_DESTROY_SESSION" | "OP_DESTROY_CLIENTID" | "OP_BIND_CONN_TO_SESSION" | "OP_RECLAIM_COMPLETE" | "OP_PUTFH" | "OP_READ" | "OP_WRITE" | "OP_COMMIT" | "OP_GETATTR") {
            return fail("NFS4ERR_NOTSUPP");
        }
        match name {
            "OP_ACCESS" => {
                let _node = self.cur(ctx)?;
                let known = if ctx.minor >= 2 { 0x1FF } else { 0x3F };
                let asked = op.u32("access") & known;
                Ok(W::new().u32(asked).u32(asked).done())
            },
            "OP_CLOSE" => self.close(ctx, op),
            "OP_COMMIT" => {
                let _file = self.cur_file(ctx)?;
                Ok(W::new().raw(&self.write_verf).done())
            },
            "OP_CREATE" => self.create(ctx, op),
            "OP_DELEGPURGE" | "OP_PUTPUBFH" | "OP_PUTROOTFH" => {
                if name != "OP_DELEGPURGE" {
                    ctx.cfh = Some(ROOT);
                }
                Ok(Vec::new())
            },
            "OP_DELEGRETURN" => {
                let (_, other) = op.stateid("deleg_stateid");
                let here = self.cur(ctx)?.id;
                // The delegation returned is the one on the current
                // filehandle (RFC 7530 sec. 16.6.4).
                match self.states.get(&other).map(|s| &s.kind) {
                    Some(StateKind::Deleg { node, .. } | StateKind::DirDeleg { node, .. }) if *node == here => {
                        drop(self.states.remove(&other));
                        Ok(Vec::new())
                    },
                    _ => fail("NFS4ERR_BAD_STATEID"),
                }
            },
            "OP_GETATTR" => {
                let node = self.cur(ctx)?;
                Ok(self.fattr(ctx.role, node, &op.bitmap("attr_request")))
            },
            "OP_GETFH" => Ok(W::new().opaque(&Self::fh_for(ctx.role, self.cur(ctx)?.id)).done()),
            "OP_LINK" => {
                let dir = self.cur_dir(ctx)?;
                let Some(source) = ctx.sfh else {
                    return fail("NFS4ERR_NOFILEHANDLE");
                };
                let name = op.bytes("newname");
                if self.fs.node(source).is_some_and(Node::is_dir) {
                    return fail("NFS4ERR_ISDIR");
                }
                if self.fs.lookup(dir, &name).is_some() {
                    return fail("NFS4ERR_EXIST");
                }
                let before = self.change(dir);
                self.fs.link(source, dir, &name);
                Ok(self.cinfo(before, dir).done())
            },
            "OP_LOCK" => self.lock(ctx, op),
            "OP_LOCKT" => {
                let file = self.cur_file(ctx)?;
                let owner = (op.u64("owner.clientid"), op.bytes("owner.owner"));
                let range = (op.u64("offset"), op.u64("length"), op.u32("locktype"));
                match self.conflict(file, &owner, range) {
                    Some(denied) => Err((k("NFS4ERR_DENIED"), denied)),
                    None => Ok(Vec::new()),
                }
            },
            "OP_LOCKU" => self.locku(ctx, op),
            "OP_LOOKUP" => {
                let dir = self.cur_dir(ctx)?;
                match self.fs.lookup(dir, op.bytes("objname")) {
                    Some(id) => {
                        ctx.cfh = Some(id);
                        Ok(Vec::new())
                    },
                    None => fail("NFS4ERR_NOENT"),
                }
            },
            "OP_LOOKUPP" => {
                let dir = self.cur_dir(ctx)?;
                if dir == ROOT {
                    return fail("NFS4ERR_NOENT");
                }
                ctx.cfh = self.fs.node(dir).map(|n| n.parent);
                Ok(Vec::new())
            },
            "OP_NVERIFY" | "OP_VERIFY" => {
                let node = self.cur(ctx)?;
                let mask = op.bitmap("obj_attributes.attrmask");
                let same = self.fattr(ctx.role, node, &mask) == W::new().bitmap(&mask).opaque(&op.bytes("obj_attributes.attr_vals")).done();
                match (name, same) {
                    ("OP_VERIFY", true) | ("OP_NVERIFY", false) => Ok(Vec::new()),
                    ("OP_VERIFY", false) => fail("NFS4ERR_NOT_SAME"),
                    _ => fail("NFS4ERR_SAME"),
                }
            },
            "OP_OPEN" => self.open(ctx, op),
            "OP_OPENATTR" => fail("NFS4ERR_NOTSUPP"),
            "OP_OPEN_CONFIRM" => {
                let (_, other) = op.stateid("open_stateid");
                let Some(StateEntry { kind: StateKind::Open { clientid, owner, .. }, .. }) = self.states.get(&other) else {
                    return fail("NFS4ERR_BAD_STATEID");
                };
                let key = (*clientid, owner.clone());
                self.owner_seqid(&key, op.u32("seqid"))?;
                let entry = self.states.get_mut(&other).expect("looked up above");
                if let StateKind::Open { confirmed, .. } = &mut entry.kind {
                    *confirmed = true;
                }
                entry.seqid += 1;
                Ok(W::new().stateid(entry.seqid, &other).done())
            },
            "OP_OPEN_DOWNGRADE" => {
                let (_, other) = op.stateid("open_stateid");
                let Some(StateEntry { kind: StateKind::Open { clientid, owner, access, deny, .. }, .. }) = self.states.get(&other) else {
                    return fail("NFS4ERR_BAD_STATEID");
                };
                let (key, had) = ((*clientid, owner.clone()), (*access, *deny));
                if ctx.minor == 0 {
                    self.owner_seqid(&key, op.u32("seqid"))?;
                }
                let (new_access, new_deny) = (op.u32("share_access") & 3, op.u32("share_deny"));
                // A downgrade gives rights up; it cannot add any.
                if new_access & !had.0 != 0 || new_deny & !had.1 != 0 || new_access == 0 {
                    return fail("NFS4ERR_INVAL");
                }
                let entry = self.states.get_mut(&other).expect("looked up above");
                if let StateKind::Open { access, deny, .. } = &mut entry.kind {
                    (*access, *deny) = (new_access, new_deny);
                }
                entry.seqid += 1;
                Ok(W::new().stateid(entry.seqid, &other).done())
            },
            "OP_PUTFH" => {
                ctx.cfh = Some(self.node_of(ctx.role, &op.bytes("object"))?);
                Ok(Vec::new())
            },
            "OP_READ" => {
                let file = self.cur_file(ctx)?;
                self.check_stateid(ctx, op.stateid("stateid"), file, false)?;
                let (offset, count) = (op.u64("offset"), (op.u32("count") as usize).min(self.knobs.max_read));
                let count = self.stripe_limit(ctx.role, offset, count)?;
                let (data, eof) = self.fs.read(file, offset, count);
                Ok(W::new().bool(eof).opaque(&data).done())
            },
            "OP_READDIR" => self.readdir(ctx, op),
            "OP_READLINK" => match &self.cur(ctx)?.kind {
                Kind::Symlink(target) => Ok(W::new().opaque(target).done()),
                _ => fail("NFS4ERR_INVAL"),
            },
            "OP_REMOVE" => {
                let dir = self.cur_dir(ctx)?;
                let target = op.bytes("target");
                let Some(id) = self.fs.lookup(dir, &target) else {
                    return fail("NFS4ERR_NOENT");
                };
                if !self.fs.children(id).is_empty() {
                    return fail("NFS4ERR_NOTEMPTY");
                }
                let before = self.change(dir);
                let _ = self.fs.unlink(dir, &target);
                Ok(self.cinfo(before, dir).done())
            },
            "OP_RENAME" => {
                let to_dir = self.cur_dir(ctx)?;
                let Some(from_dir) = ctx.sfh else {
                    return fail("NFS4ERR_NOFILEHANDLE");
                };
                let (before_from, before_to) = (self.change(from_dir), self.change(to_dir));
                if !self.fs.rename(from_dir, op.bytes("oldname"), to_dir, op.bytes("newname")) {
                    return fail("NFS4ERR_NOENT");
                }
                // The source directory's change, then the target's.
                Ok(self.cinfo(before_from, from_dir).raw(&self.cinfo(before_to, to_dir).done()).done())
            },
            "OP_RENEW" => {
                if self.clients40.get(&op.u64("clientid")).is_some_and(|c| c.confirmed) {
                    Ok(Vec::new())
                } else {
                    fail("NFS4ERR_STALE_CLIENTID")
                }
            },
            "OP_RESTOREFH" => match ctx.sfh {
                Some(saved) => {
                    ctx.cfh = Some(saved);
                    Ok(Vec::new())
                },
                None => fail("NFS4ERR_RESTOREFH"),
            },
            "OP_SAVEFH" => {
                ctx.sfh = Some(self.cur(ctx)?.id);
                Ok(Vec::new())
            },
            "OP_SECINFO" | "OP_SECINFO_NO_NAME" => {
                let node = self.cur(ctx)?.id;
                if name == "OP_SECINFO" && self.fs.lookup(node, op.bytes("name")).is_none() {
                    return fail("NFS4ERR_NOENT");
                }
                // SECINFO consumes the current filehandle (RFC 8881
                // sec. 2.6.3.1.1.8).
                if ctx.minor >= 1 {
                    ctx.cfh = None;
                }
                // AUTH_SYS, then Kerberos 5 with integrity: its OID
                // 1.2.840.113554.1.2.2 in DER, QOP 0.
                let krb5 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];
                Ok(W::new().u32(2).u32(1).u32(6).opaque(&krb5).u32(0).u32(k("RPC_GSS_SVC_INTEGRITY")).done())
            },
            "OP_SETATTR" => {
                let node = self.cur(ctx)?.id;
                let sid = op.stateid("stateid");
                let mask = op.bitmap("obj_attributes.attrmask");
                if bit_numbers(&mask).contains(&4) {
                    self.check_stateid(ctx, sid, node, true).map_err(|(st, _)| (st, W::new().bitmap(&[]).done()))?;
                }
                match self.apply_attrs(node, &mask, &op.bytes("obj_attributes.attr_vals")) {
                    Ok(set) => Ok(W::new().bitmap(&set).done()),
                    Err(status) => Err((status, W::new().bitmap(&[]).done())),
                }
            },
            "OP_SETCLIENTID" => {
                let id = self.fresh();
                let confirm = id.to_le_bytes();
                let client = Client40 { name: op.bytes("client.id"), confirm, confirmed: false, cb_program: op.u32("callback.cb_program"), cb_addr: op.string("callback.cb_location.na_r_addr"), cb_ident: op.u32("callback_ident") };
                drop(self.clients40.insert(id, client));
                Ok(W::new().u64(id).raw(&confirm).done())
            },
            "OP_SETCLIENTID_CONFIRM" => {
                let id = op.u64("clientid");
                let Some(name) = self.clients40.get(&id).filter(|c| c.confirm[..] == op.bytes("setclientid_confirm")[..]).map(|c| c.name.clone()) else {
                    return fail("NFS4ERR_STALE_CLIENTID");
                };
                // A new incarnation of a client replaces the old one and
                // everything it held (RFC 7530 sec. 16.33.5).
                let old: Vec<u64> = self.clients40.iter().filter(|(other, c)| **other != id && c.name == name).map(|(other, _)| *other).collect();
                for gone in old {
                    self.forget_client(gone);
                }
                self.clients40.get_mut(&id).expect("looked up above").confirmed = true;
                Ok(Vec::new())
            },
            "OP_WRITE" => {
                let file = self.cur_file(ctx)?;
                self.check_stateid(ctx, op.stateid("stateid"), file, true)?;
                let (offset, data) = (op.u64("offset"), op.bytes("data"));
                let take = self.stripe_limit(ctx.role, offset, data.len().min(self.knobs.max_write))?;
                self.fs.write(file, offset, &data[..take]);
                // Unstable data is acknowledged as unstable; anything
                // stronger is written through.
                let committed = if op.u32("stable") == 0 { 0 } else { k("FILE_SYNC4") };
                Ok(W::new().u32(take as u32).u32(committed).raw(&self.write_verf).done())
            },
            "OP_RELEASE_LOCKOWNER" => {
                let key = (op.u64("lock_owner.clientid"), op.bytes("lock_owner.owner"));
                let held = self.states.values().any(|s| matches!(&s.kind, StateKind::Lock { clientid, owner, ranges, .. } if (*clientid, owner) == (key.0, &key.1) && !ranges.is_empty()));
                if held {
                    return fail("NFS4ERR_LOCKS_HELD");
                }
                let _ = self.lock_owners.remove(&key);
                self.states.retain(|_, s| !matches!(&s.kind, StateKind::Lock { clientid, owner, .. } if (*clientid, owner) == (key.0, &key.1)));
                Ok(Vec::new())
            },
            "OP_EXCHANGE_ID" => self.exchange_id(ctx, op),
            "OP_CREATE_SESSION" => self.create_session(ctx, op),
            "OP_DESTROY_SESSION" => {
                let id: [u8; 16] = op.fixed("dsa_sessionid");
                if self.sessions.remove(&id).is_some() { Ok(Vec::new()) } else { fail("NFS4ERR_BADSESSION") }
            },
            "OP_DESTROY_CLIENTID" => {
                let id = op.u64("dca_clientid");
                if !self.clients41.contains_key(&id) {
                    return fail("NFS4ERR_STALE_CLIENTID");
                }
                if self.sessions.values().any(|s| s.clientid == id) {
                    return fail("NFS4ERR_CLIENTID_BUSY");
                }
                self.forget_client(id);
                Ok(Vec::new())
            },
            "OP_BIND_CONN_TO_SESSION" => {
                let id: [u8; 16] = op.fixed("bctsa_sessid");
                let Some(session) = self.sessions.get_mut(&id) else {
                    return fail("NFS4ERR_BADSESSION");
                };
                let dir = op.u32("bctsa_dir");
                let bound = if dir == k("CDFC4_FORE") {
                    k("CDFS4_FORE")
                } else {
                    session.back_conn = Some(ctx.conn);
                    if dir == k("CDFC4_BACK") { k("CDFS4_BACK") } else { k("CDFS4_BOTH") }
                };
                Ok(W::new().raw(&id).u32(bound).bool(false).done())
            },
            "OP_BACKCHANNEL_CTL" => {
                let session = ctx.session.and_then(|id| self.sessions.get_mut(&id)).expect("SEQUENCE ran first");
                session.cb_program = op.u32("bca_cb_program");
                Ok(Vec::new())
            },
            "OP_RECLAIM_COMPLETE" => {
                let client = ctx.clientid.and_then(|id| self.clients41.get_mut(&id)).expect("SEQUENCE ran first");
                if std::mem::replace(&mut client.reclaim_done, true) { fail("NFS4ERR_COMPLETE_ALREADY") } else { Ok(Vec::new()) }
            },
            "OP_FREE_STATEID" => {
                let (_, other) = op.stateid("fsa_stateid");
                match self.states.get(&other).map(|s| &s.kind) {
                    None => fail("NFS4ERR_BAD_STATEID"),
                    Some(StateKind::Lock { ranges, .. }) if !ranges.is_empty() => fail("NFS4ERR_LOCKS_HELD"),
                    Some(_) => {
                        drop(self.states.remove(&other));
                        Ok(Vec::new())
                    },
                }
            },
            "OP_TEST_STATEID" => {
                let mut out = W::new().u32(op.count("ts_stateids") as u32);
                for i in 0..op.count("ts_stateids") {
                    let (seqid, other) = op.stateid(&format!("ts_stateids[{i}]"));
                    out = out.u32(match self.states.get(&other) {
                        None => k("NFS4ERR_BAD_STATEID"),
                        Some(StateEntry { kind: StateKind::Deleg { revoked: true, .. }, .. }) => k("NFS4ERR_DELEG_REVOKED"),
                        Some(entry) if seqid != 0 && seqid < entry.seqid => k("NFS4ERR_OLD_STATEID"),
                        Some(entry) if seqid > entry.seqid => k("NFS4ERR_BAD_STATEID"),
                        Some(_) => 0,
                    });
                }
                Ok(out.done())
            },
            "OP_SET_SSV" => {
                let (seq_args, seq_res) = ctx.sequence.clone().expect("SEQUENCE ran first");
                let client = ctx.clientid.and_then(|id| self.clients41.get_mut(&id)).expect("SEQUENCE ran first");
                // Only a client that asked for SP4_SSV has an SSV to set
                // (RFC 8881 sec. 18.47.3).
                let Some(ssv) = client.ssv.as_mut() else {
                    return fail("NFS4ERR_INVAL");
                };
                let change = op.bytes("ssa_ssv");
                if change.len() != ssv.value.len() {
                    return fail("NFS4ERR_INVAL");
                }
                // The client proves it knows the SSV as it is: an HMAC over
                // the SEQUENCE arguments under subkey SSV4_SUBKEY_MIC_I2T.
                if op.bytes("ssa_digest") != ssv.digest(k("SSV4_SUBKEY_MIC_I2T"), &seq_args) {
                    return fail("NFS4ERR_BAD_SESSION_DIGEST");
                }
                for (byte, delta) in ssv.value.iter_mut().zip(&change) {
                    *byte ^= delta;
                }
                // And the server that it knows the new one: over the
                // SEQUENCE result, under SSV4_SUBKEY_MIC_T2I.
                Ok(W::new().opaque(&ssv.digest(k("SSV4_SUBKEY_MIC_T2I"), &seq_res)).done())
            },
            _ => self.dispatch_ext(ctx, name, op),
        }
    }

    // -----------------------------------------------------------------------
    // Client IDs and sessions
    // -----------------------------------------------------------------------

    /// Drop a client and everything it holds.
    fn forget_client(&mut self, id: u64) {
        drop(self.clients40.remove(&id));
        drop(self.clients41.remove(&id));
        self.sessions.retain(|_, s| s.clientid != id);
        self.owners.retain(|(client, _), _| *client != id);
        self.lock_owners.retain(|(client, _), _| *client != id);
        self.states.retain(|_, s| s.kind.clientid() != Some(id));
    }

    fn exchange_id(&mut self, ctx: &Ctx, op: &Op<'_>) -> OpRes {
        let (owner, verifier) = (op.bytes("eia_clientowner.co_ownerid"), op.bytes("eia_clientowner.co_verifier"));
        let how = op.u32("eia_state_protect.spa_how");
        let existing = self.clients41.iter().find(|(_, c)| c.owner == owner).map(|(id, c)| (*id, c.confirmed, c.verifier == verifier));
        let (id, confirmed) = match existing {
            // The same incarnation asking again: nothing changes.
            Some((id, true, true)) => (id, true),
            other => {
                // A new client, or a new incarnation of one: the old record
                // and its state go (RFC 8881 sec. 18.35.4).
                if let Some((old, _, _)) = other {
                    self.forget_client(old);
                }
                let id = self.fresh();
                // SP4_SSV: the first hash and the first cipher offered, and a
                // 32-byte SSV, all zeros to begin with.
                let ssv = (how == k("SP4_SSV")).then(|| {
                    let last = |list: &str| op.bytes(&format!("eia_state_protect.spa_ssv_parms.{list}[0]")).last().copied().unwrap_or(0);
                    let key_len = match last("ssp_encr_algs") {
                        2 => 16,
                        22 => 24,
                        _ => 32,
                    };
                    MockSsv { hash: last("ssp_hash_algs"), key_len, value: vec![0; 32] }
                });
                drop(self.clients41.insert(id, Client41 { owner, verifier, next_cs_seq: 1, confirmed: false, reclaim_done: false, cs_cache: None, state_protect: how, ssv }));
                (id, false)
            },
        };
        let client = &self.clients41[&id];
        let role = match ctx.role {
            Role::Ds(_) => k("EXCHGID4_FLAG_USE_PNFS_DS"),
            Role::Mds if self.knobs.layouts => k("EXCHGID4_FLAG_USE_PNFS_MDS"),
            Role::Mds => k("EXCHGID4_FLAG_USE_NON_PNFS"),
        };
        let flags = role | if confirmed { k("EXCHGID4_FLAG_CONFIRMED_R") } else { 0 };
        let mut out = W::new().u64(id).u32(client.next_cs_seq).u32(flags).u32(how);
        // Grant what was asked: the operations to protect, and for SSV the
        // first algorithm of each list.
        if how == k("SP4_MACH_CRED") {
            out = out.bitmap(&op.bitmap("eia_state_protect.spa_mach_ops.spo_must_enforce")).bitmap(&op.bitmap("eia_state_protect.spa_mach_ops.spo_must_allow"));
        } else if how == k("SP4_SSV") {
            out = out.bitmap(&op.bitmap("eia_state_protect.spa_ssv_parms.ssp_ops.spo_must_enforce")).bitmap(&op.bitmap("eia_state_protect.spa_ssv_parms.ssp_ops.spo_must_allow")).u32(0).u32(0).u32(32).u32(op.u32("eia_state_protect.spa_ssv_parms.ssp_window")).u32(0);
        }
        // Server owner and scope, then the server's implementation ID.
        Ok(out.u64(0).str("mock-server").str("mock-scope").u32(1).str("example.org").str("mock").time(0, 0).done())
    }

    fn create_session(&mut self, ctx: &Ctx, op: &Op<'_>) -> OpRes {
        let (id, sequence) = (op.u64("csa_clientid"), op.u32("csa_sequence"));
        let granted = op.u32("csa_fore_chan_attrs.ca_maxrequests").clamp(1, self.knobs.slots);
        let Some(client) = self.clients41.get_mut(&id) else {
            return fail("NFS4ERR_STALE_CLIENTID");
        };
        if let Some((cached, reply)) = &client.cs_cache
            && *cached == sequence
        {
            return Ok(reply.clone());
        }
        if sequence != client.next_cs_seq {
            return fail("NFS4ERR_SEQ_MISORDERED");
        }
        client.next_cs_seq += 1;
        client.confirmed = true;

        let back = k("CREATE_SESSION4_FLAG_CONN_BACK_CHAN");
        let flags = op.u32("csa_flags") & back;
        let chan = |which: &str, maxrequests: u32| {
            let attr = |field: &str| op.u32(&format!("{which}.{field}"));
            W::new().u32(attr("ca_headerpadsize")).u32(attr("ca_maxrequestsize")).u32(attr("ca_maxresponsesize")).u32(attr("ca_maxresponsesize_cached")).u32(attr("ca_maxoperations")).u32(maxrequests).u32(0).done()
        };
        let fresh = self.next_id + 1;
        self.next_id = fresh;
        let mut sessionid = [0u8; 16];
        sessionid[..8].copy_from_slice(b"session!");
        sessionid[8..].copy_from_slice(&fresh.to_be_bytes());
        let body = W::new().raw(&sessionid).u32(sequence).u32(flags).raw(&chan("csa_fore_chan_attrs", granted)).raw(&chan("csa_back_chan_attrs", op.u32("csa_back_chan_attrs.ca_maxrequests"))).done();
        self.clients41.get_mut(&id).expect("looked up above").cs_cache = Some((sequence, body.clone()));
        drop(self.sessions.insert(sessionid, Session { clientid: id, slots: vec![Slot::default(); granted as usize], target_highest_slotid: granted.saturating_sub(1), minor: ctx.minor, back_conn: (flags != 0).then_some(ctx.conn), cb_program: op.u32("csa_cb_program"), cb_sequence: 0 }));
        Ok(body)
    }

    // -----------------------------------------------------------------------
    // State-owner sequences (NFSv4.0)
    // -----------------------------------------------------------------------

    /// Check an open-owner's seqid and spend it (RFC 7530 sec. 9.1.7).
    fn owner_seqid(&mut self, key: &(u64, Vec<u8>), seqid: u32) -> Result<(), (u32, Vec<u8>)> {
        match self.owners.get_mut(key) {
            Some(last) if seqid == last.wrapping_add(1).max(1) => *last = seqid,
            Some(_) => return fail("NFS4ERR_BAD_SEQID"),
            // An owner the server has not seen starts wherever it likes.
            None => drop(self.owners.insert(key.clone(), seqid)),
        }
        Ok(())
    }

    fn lock_seqid(&mut self, key: &(u64, Vec<u8>), seqid: u32) -> Result<(), (u32, Vec<u8>)> {
        match self.lock_owners.get_mut(key) {
            Some(last) if seqid == last.wrapping_add(1).max(1) => *last = seqid,
            Some(_) => return fail("NFS4ERR_BAD_SEQID"),
            None => drop(self.lock_owners.insert(key.clone(), seqid)),
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Stateids
    // -----------------------------------------------------------------------

    pub(super) fn new_state(&mut self, tag: u8, kind: StateKind) -> (u32, [u8; 12]) {
        let id = self.fresh();
        let other: [u8; 12] = [[tag, 0, 0, 0].as_slice(), &id.to_be_bytes()].concat().try_into().expect("12 bytes");
        drop(self.states.insert(other, StateEntry { seqid: 1, kind }));
        (1, other)
    }

    /// May `stateid` be used for I/O on `node`?
    pub(super) fn check_stateid(&self, ctx: &Ctx, stateid: (u32, [u8; 12]), node: u64, write: bool) -> Result<(), (u32, Vec<u8>)> {
        let stateid = if stateid == CURRENT && ctx.minor >= 1 { ctx.current_stateid.ok_or((k("NFS4ERR_BAD_STATEID"), Vec::new()))? } else { stateid };
        if stateid == ANONYMOUS || stateid == BYPASS {
            // Without an open there is no share reservation of its own, but
            // others' still hold: a deny of this access refuses it.
            let need = if write { 2 } else { 1 };
            let denied = self.states.values().any(|s| matches!(&s.kind, StateKind::Open { node: n, deny, .. } if *n == node && deny & need != 0));
            return if denied && stateid == ANONYMOUS { fail("NFS4ERR_LOCKED") } else { Ok(()) };
        }
        let Some(entry) = self.states.get(&stateid.1) else {
            return fail("NFS4ERR_BAD_STATEID");
        };
        if stateid.0 != 0 && stateid.0 < entry.seqid {
            return fail("NFS4ERR_OLD_STATEID");
        }
        if stateid.0 > entry.seqid {
            return fail("NFS4ERR_BAD_STATEID");
        }
        match &entry.kind {
            StateKind::Open { node: n, access, .. } if *n == node => {
                if write && access & 2 == 0 {
                    return fail("NFS4ERR_OPENMODE");
                }
                Ok(())
            },
            StateKind::Lock { node: n, .. } if *n == node => Ok(()),
            StateKind::Deleg { revoked: true, .. } => fail("NFS4ERR_DELEG_REVOKED"),
            StateKind::Deleg { node: n, write: w, .. } if *n == node => {
                if write && !w {
                    return fail("NFS4ERR_OPENMODE");
                }
                Ok(())
            },
            // A copy between servers reads with the stateid COPY_NOTIFY gave.
            StateKind::CopyNotify { node: n } if *n == node && !write => Ok(()),
            _ => fail("NFS4ERR_BAD_STATEID"),
        }
    }

    /// On a data server, only the stripe units that are this server's can
    /// be read or written (RFC 8881 sec. 13.4.4): the bytes of the request
    /// that fall in one, or `NFS4ERR_PNFS_IO_HOLE` when it starts outside.
    fn stripe_limit(&self, role: Role, offset: u64, count: usize) -> Result<usize, (u32, Vec<u8>)> {
        let Role::Ds(index) = role else {
            return Ok(count);
        };
        let unit = ext::STRIPE_UNIT;
        // The data server of a flexible-files layout holds whole files.
        if u64::from(index) >= ext::DATA_SERVERS {
            return Ok(count);
        }
        if (offset / unit) % ext::DATA_SERVERS != u64::from(index) {
            return fail("NFS4ERR_PNFS_IO_HOLE");
        }
        Ok(count.min((unit - offset % unit) as usize))
    }

    // -----------------------------------------------------------------------
    // Attributes
    // -----------------------------------------------------------------------

    pub(super) fn change(&self, id: u64) -> u64 {
        self.fs.node(id).map_or(0, |n| n.change)
    }

    /// `change_info4` for a directory changed since `before`.
    pub(super) fn cinfo(&self, before: u64, dir: u64) -> W {
        W::new().bool(true).u64(before).u64(self.change(dir))
    }

    /// `fattr4`: the attributes of `request` the server supports.
    fn fattr(&self, role: Role, node: &Node, request: &[u32]) -> Vec<u8> {
        let mut values = W::new();
        let mut returned = Vec::new();
        for number in bit_numbers(request).into_iter().filter(|n| SUPPORTED_ATTRS.contains(n)) {
            returned.push(number);
            values = match number {
                0 => values.bitmap(&bits(&SUPPORTED_ATTRS)),
                1 => values.u32(node.ftype()),
                3 => values.u64(node.change),
                4 => values.u64(node.size()),
                8 => values.u64(7).u64(0x4d4f_434b),
                10 => values.u32(90),
                19 => values.opaque(&Self::fh_for(role, node.id)),
                20 => values.u64(node.id),
                30 => values.u64(self.knobs.max_read as u64),
                31 => values.u64(self.knobs.max_write as u64),
                33 => values.u32(node.mode),
                35 => values.u32(node.nlink),
                36 => values.str(&node.owner),
                37 => values.str(&node.group),
                41 => match node.kind {
                    Kind::Special(_, (major, minor)) => values.u32(major).u32(minor),
                    _ => values.u32(0).u32(0),
                },
                45 => values.u64(node.space_used()),
                _ => values.time(node.mtime.0, node.mtime.1),
            };
        }
        W::new().bitmap(&bits(&returned)).opaque(&values.0).done()
    }

    /// Set the attributes of `mask`, whose values are `values`; the bitmap
    /// of those set, or the status for the first that could not be.
    pub(super) fn apply_attrs(&mut self, id: u64, mask: &[u32], values: &[u8]) -> Result<Vec<u32>, u32> {
        let mut r = R(values);
        let mut set = Vec::new();
        let bad = k("NFS4ERR_BADXDR");
        for number in bit_numbers(mask) {
            match number {
                4 => {
                    let size = r.u64().ok_or(bad)?;
                    if !self.fs.node(id).is_some_and(Node::is_file) {
                        return Err(k("NFS4ERR_INVAL"));
                    }
                    self.fs.truncate(id, size);
                },
                33 => {
                    let mode = r.u32().ok_or(bad)?;
                    self.fs.nodes.get_mut(&id).expect("the current filehandle").mode = mode & 0o7777;
                },
                36 | 37 => {
                    let who = String::from_utf8(r.opaque().ok_or(bad)?).map_err(|_| k("NFS4ERR_BADOWNER"))?;
                    let node = self.fs.nodes.get_mut(&id).expect("the current filehandle");
                    if number == 36 {
                        node.owner = who;
                    } else {
                        node.group = who;
                    }
                },
                // time_access_set and time_modify_set (settime4): how, and
                // for SET_TO_CLIENT_TIME4 the time.
                48 | 54 => {
                    if r.u32().ok_or(bad)? == 1 {
                        let (seconds, nseconds) = (r.u64().ok_or(bad)?, r.u32().ok_or(bad)?);
                        if number == 54 {
                            self.fs.nodes.get_mut(&id).expect("the current filehandle").mtime = (seconds as i64, nseconds);
                        }
                    }
                },
                _ => return Err(k("NFS4ERR_ATTRNOTSUPP")),
            }
            set.push(number);
        }
        self.fs.touch(id);
        Ok(bits(&set))
    }

    // -----------------------------------------------------------------------
    // Directories
    // -----------------------------------------------------------------------

    fn create(&mut self, ctx: &mut Ctx, op: &Op<'_>) -> OpRes {
        let dir = self.cur_dir(ctx)?;
        let name = op.bytes("objname");
        let kind = match op.u32("objtype.type") {
            2 => Kind::Dir(std::collections::BTreeMap::new()),
            5 => Kind::Symlink(op.bytes("objtype.linkdata")),
            t @ (3 | 4) => Kind::Special(t, (op.u32("objtype.devdata.specdata1"), op.u32("objtype.devdata.specdata2"))),
            t @ (6 | 7) => Kind::Special(t, (0, 0)),
            _ => return fail("NFS4ERR_BADTYPE"),
        };
        // The one byte no name may hold, whatever its encoding.
        if name.is_empty() || name.contains(&b'/') {
            return fail("NFS4ERR_INVAL");
        }
        if self.fs.lookup(dir, &name).is_some() {
            return fail("NFS4ERR_EXIST");
        }
        let before = self.change(dir);
        let mode = if matches!(kind, Kind::Dir(_)) { 0o755 } else { 0o644 };
        let id = self.fs.add(dir, &name, kind, mode);
        let set = self.apply_attrs(id, &op.bitmap("createattrs.attrmask"), &op.bytes("createattrs.attr_vals")).map_err(|st| (st, Vec::new()))?;
        ctx.cfh = Some(id);
        Ok(self.cinfo(before, dir).bitmap(&set).done())
    }

    fn readdir(&mut self, ctx: &Ctx, op: &Op<'_>) -> OpRes {
        self.readdir_maxcounts.push(op.u32("maxcount"));
        let dir = self.cur_dir(ctx)?;
        let verifier = self.change(dir).to_be_bytes();
        let cookie = op.u64("cookie");
        // A cookie from before the directory changed cannot be resumed
        // (RFC 7530 sec. 16.24.4).
        if cookie != 0 && op.bytes("cookieverf") != verifier {
            return fail("NFS4ERR_NOT_SAME");
        }
        let entries = self.fs.children(dir);
        let request = op.bitmap("attr_request");
        let page: Vec<_> = entries.iter().enumerate().skip(cookie as usize).take(self.knobs.readdir_page.max(1)).collect();
        let eof = cookie as usize + page.len() >= entries.len();
        let mut out = W::new().raw(&verifier);
        for (index, (name, id)) in page {
            let node = self.fs.node(*id).expect("a directory entry names a node");
            // The cookie resumes after this entry: one more than its place.
            out = out.bool(true).u64(index as u64 + 1).opaque(name).raw(&self.fattr(ctx.role, node, &request));
        }
        Ok(out.bool(false).bool(eof).done())
    }

    // -----------------------------------------------------------------------
    // Opens
    // -----------------------------------------------------------------------

    /// Whether the client behind this COMPOUND can be called back.
    fn can_call_back(&self, ctx: &Ctx, clientid: u64) -> bool {
        match ctx.session {
            Some(id) => self.sessions.get(&id).is_some_and(|s| s.back_conn.is_some()),
            None => self.clients40.get(&clientid).is_some_and(|c| !c.cb_addr.starts_with("0.0.0.0")),
        }
    }

    fn open(&mut self, ctx: &mut Ctx, op: &Op<'_>) -> OpRes {
        let _here = self.cur(ctx)?;
        let v40 = ctx.minor == 0;
        let clientid = if v40 { op.u64("owner.clientid") } else { ctx.clientid.expect("SEQUENCE ran first") };
        if v40 && !self.clients40.get(&clientid).is_some_and(|c| c.confirmed) {
            return fail("NFS4ERR_STALE_CLIENTID");
        }
        let key = (clientid, op.bytes("owner.owner"));
        let first_open_by_owner = !self.owners.contains_key(&key);
        if v40 {
            self.owner_seqid(&key, op.u32("seqid"))?;
        }

        // What is claimed, and whether this is the time for it.
        let claim = op.u32("claim.claim");
        let reclaim = claim == k("CLAIM_PREVIOUS");
        let in_grace = self.knobs.grace || (!v40 && !self.clients41.get(&clientid).is_some_and(|c| c.reclaim_done));
        if in_grace && !reclaim {
            return fail("NFS4ERR_GRACE");
        }
        if reclaim && !in_grace {
            return fail("NFS4ERR_NO_GRACE");
        }

        let (access, deny) = (op.u32("share_access"), op.u32("share_deny"));
        let want = access & k("OPEN4_SHARE_ACCESS_WANT_DELEG_MASK");
        let access = access & 3;
        if access == 0 {
            return fail("NFS4ERR_INVAL");
        }

        // Find or create the file.
        let mut attrset = Vec::new();
        let (dir, before) = (ctx.cfh.expect("checked above"), self.change(ctx.cfh.expect("checked above")));
        let by_name = if claim == k("CLAIM_NULL") {
            Some(op.bytes("claim.file"))
        } else if claim == k("CLAIM_DELEGATE_CUR") {
            let (_, other) = op.stateid("claim.delegate_cur_info.delegate_stateid");
            if !matches!(self.states.get(&other).map(|s| &s.kind), Some(StateKind::Deleg { clientid: c, .. }) if *c == clientid) {
                return fail("NFS4ERR_BAD_STATEID");
            }
            Some(op.bytes("claim.delegate_cur_info.file"))
        } else if claim == k("CLAIM_DELEG_CUR_FH") {
            let (_, other) = op.stateid("claim.oc_delegate_stateid");
            if !matches!(self.states.get(&other).map(|s| &s.kind), Some(StateKind::Deleg { clientid: c, .. }) if *c == clientid) {
                return fail("NFS4ERR_BAD_STATEID");
            }
            None
        } else if claim == k("CLAIM_PREVIOUS") || claim == k("CLAIM_FH") {
            None
        } else {
            return fail("NFS4ERR_NOTSUPP");
        };
        let file = match by_name {
            None => self.cur_file(ctx)?,
            Some(name) => {
                let dir = self.cur_dir(ctx)?;
                let creating = op.u32("openhow.opentype") == k("OPEN4_CREATE");
                match (self.fs.lookup(dir, &name), creating) {
                    (None, false) => return fail("NFS4ERR_NOENT"),
                    (existing, true) => {
                        let mode = op.u32("openhow.how.mode");
                        let exclusive = mode == k("EXCLUSIVE4") || mode == k("EXCLUSIVE4_1");
                        let verifier: Option<[u8; 8]> = if mode == k("EXCLUSIVE4") {
                            Some(op.fixed("openhow.how.createverf"))
                        } else if mode == k("EXCLUSIVE4_1") {
                            Some(op.fixed("openhow.how.ch_createboth.cva_verf"))
                        } else {
                            None
                        };
                        let attrs = if mode == k("EXCLUSIVE4") {
                            None
                        } else if mode == k("EXCLUSIVE4_1") {
                            Some("openhow.how.ch_createboth.cva_attrs")
                        } else {
                            Some("openhow.how.createattrs")
                        };
                        let id = match existing {
                            // An exclusive create of a file that exists is
                            // the same request again if the verifier is the
                            // one stored, and a failure if not (RFC 7530
                            // sec. 16.16.5).
                            Some(id) if exclusive => {
                                if self.fs.node(id).and_then(|n| n.create_verf) != verifier {
                                    return fail("NFS4ERR_EXIST");
                                }
                                return self.opened(ctx, op, key, first_open_by_owner, id, access, deny, want, before, dir, Vec::new());
                            },
                            Some(_) if mode == k("GUARDED4") => return fail("NFS4ERR_EXIST"),
                            Some(id) => id,
                            None => {
                                let id = self.fs.add_file(dir, &name, &[]);
                                self.fs.nodes.get_mut(&id).expect("just added").create_verf = verifier;
                                id
                            },
                        };
                        if let Some(path) = attrs {
                            ctx.cfh = Some(id);
                            let _file = self.cur_file(ctx)?;
                            attrset = self.apply_attrs(id, &op.bitmap(&format!("{path}.attrmask")), &op.bytes(&format!("{path}.attr_vals"))).map_err(|st| (st, Vec::new()))?;
                        }
                        id
                    },
                    (Some(id), false) => id,
                }
            },
        };
        ctx.cfh = Some(file);
        let file = self.cur_file(ctx)?;
        self.opened(ctx, op, key, first_open_by_owner, file, access, deny, want, before, dir, attrset)
    }

    /// The second half of OPEN: share reservations, the open state, the
    /// delegation, and the reply.
    fn opened(&mut self, ctx: &mut Ctx, op: &Op<'_>, key: (u64, Vec<u8>), first_open_by_owner: bool, file: u64, access: u32, deny: u32, want: u32, before: u64, dir: u64, attrset: Vec<u32>) -> OpRes {
        let (clientid, owner) = key;
        let v40 = ctx.minor == 0;
        ctx.cfh = Some(file);

        // Share reservations: other owners' opens of this file.
        let conflict = self.states.values().any(|s| matches!(&s.kind, StateKind::Open { node, clientid: c, owner: o, access: a, deny: d, .. } if *node == file && (*c, o) != (clientid, &owner) && (access & d != 0 || deny & a != 0)));
        if conflict {
            return fail("NFS4ERR_SHARE_DENIED");
        }
        // Another client's delegation in the way is recalled, and this open
        // waits for it to come back.
        let mut blocked = false;
        for entry in self.states.values_mut() {
            if let StateKind::Deleg { node, clientid: c, write, recalled, .. } = &mut entry.kind
                && *node == file
                && *c != clientid
                && (*write || access & 2 != 0)
            {
                *recalled = true;
                blocked = true;
            }
        }
        if blocked {
            return fail("NFS4ERR_DELAY");
        }

        // One open state per (owner, file); a second OPEN upgrades it.
        let existing = self.states.iter().find(|(_, s)| matches!(&s.kind, StateKind::Open { node, clientid: c, owner: o, .. } if *node == file && (*c, o) == (clientid, &owner))).map(|(other, _)| *other);
        let confirm = v40 && first_open_by_owner && self.knobs.require_confirm;
        let stateid = match existing {
            Some(other) => {
                let entry = self.states.get_mut(&other).expect("found above");
                if let StateKind::Open { access: a, deny: d, .. } = &mut entry.kind {
                    *a |= access;
                    *d |= deny;
                }
                entry.seqid += 1;
                (entry.seqid, other)
            },
            None => self.new_state(b'O', StateKind::Open { node: file, clientid, owner: owner.clone(), access, deny, confirmed: !confirm }),
        };
        ctx.current_stateid = Some(stateid);

        let claim = op.u32("claim.claim");
        let delegation = self.delegation_for(ctx, clientid, file, access, want, claim, !v40);
        let rflags = k("OPEN4_RESULT_LOCKTYPE_POSIX") | if confirm { k("OPEN4_RESULT_CONFIRM") } else { 0 };
        Ok(W::new().stateid(stateid.0, &stateid.1).raw(&self.cinfo(before, dir).done()).u32(rflags).bitmap(&attrset).raw(&delegation).done())
    }

    /// `open_delegation4` for an open of `file`: a delegation if the server
    /// is handing them out and nothing stands in the way.
    pub(super) fn delegation_for(&mut self, ctx: &Ctx, clientid: u64, file: u64, access: u32, want: u32, claim: u32, extended: bool) -> Vec<u8> {
        let none = |why: &str, flag: Option<bool>| {
            // Only a client that said what it wants is told why not
            // (RFC 8881 sec. 18.16.3).
            if !extended || want == 0 {
                return W::new().u32(k("OPEN_DELEGATE_NONE")).done();
            }
            let out = W::new().u32(k("OPEN_DELEGATE_NONE_EXT")).u32(k(why));
            flag.map_or(out.clone(), |f| out.bool(f)).done()
        };
        if want == k("OPEN4_SHARE_ACCESS_WANT_NO_DELEG") {
            return none("WND4_NOT_WANTED", None);
        }
        // A client holds at most one delegation on a file; an open made
        // under the one it has gets no second.
        let holds = self.states.values().any(|s| matches!(&s.kind, StateKind::Deleg { node, clientid: c, .. } if (*node, *c) == (file, clientid)));
        if holds {
            return W::new().u32(k("OPEN_DELEGATE_NONE")).done();
        }
        // A reclaim gets back what the client says it held.
        let reclaimed = (claim == k("CLAIM_PREVIOUS")).then(|| ());
        let kind = match (self.knobs.delegate, want) {
            (Delegate::Never, _) if reclaimed.is_none() => return none("WND4_RESOURCE", Some(false)),
            (_, w) if w == k("OPEN4_SHARE_ACCESS_WANT_READ_DELEG") => Delegate::Read,
            (Delegate::Write, _) if access & 2 != 0 => Delegate::Write,
            (Delegate::Write | Delegate::Read, _) => Delegate::Read,
            (Delegate::Never, _) => Delegate::Read,
        };
        if !self.can_call_back(ctx, clientid) {
            return none("WND4_RESOURCE", Some(false));
        }
        // Anyone else with the file open is contention.
        let others = self.states.values().any(|s| matches!(&s.kind, StateKind::Open { node, clientid: c, access: a, .. } if *node == file && *c != clientid && (kind == Delegate::Write || a & 2 != 0)));
        if others {
            return none("WND4_CONTENTION", Some(false));
        }
        let write = kind == Delegate::Write;
        let (seqid, other) = self.new_state(b'D', StateKind::Deleg { node: file, clientid, write, recalled: false, revoked: false });
        // An ACE allowing everyone what the delegation covers.
        let ace = W::new().u32(0).u32(0).u32(if write { 0x0016_019F } else { 0x0012_0081 }).str("EVERYONE@").done();
        let out = W::new().u32(k(if write { "OPEN_DELEGATE_WRITE" } else { "OPEN_DELEGATE_READ" })).stateid(seqid, &other).bool(false);
        if write { out.u32(k("NFS_LIMIT_SIZE")).u64(1 << 30).raw(&ace).done() } else { out.raw(&ace).done() }
    }

    fn close(&mut self, ctx: &mut Ctx, op: &Op<'_>) -> OpRes {
        let file = self.cur_file(ctx)?;
        let (_, other) = op.stateid("open_stateid");
        let Some(StateEntry { seqid, kind: StateKind::Open { node, clientid, owner, .. } }) = self.states.get(&other) else {
            return fail("NFS4ERR_BAD_STATEID");
        };
        let (seqid, key) = (*seqid, (*clientid, owner.clone()));
        if *node != file {
            return fail("NFS4ERR_BAD_STATEID");
        }
        if ctx.minor == 0 {
            self.owner_seqid(&key, op.u32("seqid"))?;
        }
        // The open goes, and with it the locks taken under it and, when the
        // server said so, the layout.
        drop(self.states.remove(&other));
        let return_on_close = self.knobs.return_on_close;
        self.states.retain(|_, s| match &s.kind {
            StateKind::Lock { node: n, clientid: c, .. } => (*n, *c) != (file, key.0),
            StateKind::Layout { node: n, clientid: c, .. } => !(return_on_close && (*n, *c) == (file, key.0)),
            _ => true,
        });
        Ok(W::new().stateid(seqid + 1, &other).done())
    }

    // -----------------------------------------------------------------------
    // Byte-range locks
    // -----------------------------------------------------------------------

    /// A lock held by someone other than `owner` that `range` conflicts
    /// with, as a `LOCK4denied`.
    fn conflict(&self, file: u64, owner: &(u64, Vec<u8>), range: Range) -> Option<Vec<u8>> {
        let is_write = |t: u32| t == k("WRITE_LT") || t == k("WRITEW_LT");
        let end = |r: &Range| if r.1 == u64::MAX { u64::MAX } else { r.0.saturating_add(r.1) };
        self.states.values().find_map(|s| match &s.kind {
            StateKind::Lock { node, clientid, owner: o, ranges } if *node == file && (*clientid, o) != (owner.0, &owner.1) => {
                ranges.iter().find(|held| held.0 < end(&range) && range.0 < end(held) && (is_write(held.2) || is_write(range.2))).map(|held| W::new().u64(held.0).u64(held.1).u32(held.2).u64(*clientid).opaque(o).done())
            },
            _ => None,
        })
    }

    fn lock(&mut self, ctx: &mut Ctx, op: &Op<'_>) -> OpRes {
        let file = self.cur_file(ctx)?;
        let range: Range = (op.u64("offset"), op.u64("length"), op.u32("locktype"));
        if range.1 == 0 {
            return fail("NFS4ERR_INVAL");
        }
        let v40 = ctx.minor == 0;
        // Which lock-owner, and under which open.
        let (lock_key, existing) = if op.bool("locker.new_lock_owner") {
            let (_, open_other) = op.stateid("locker.open_owner.open_stateid");
            let Some(StateEntry { kind: StateKind::Open { node, clientid, owner, access, .. }, .. }) = self.states.get(&open_other) else {
                return fail("NFS4ERR_BAD_STATEID");
            };
            if *node != file {
                return fail("NFS4ERR_BAD_STATEID");
            }
            let (open_key, access) = ((*clientid, owner.clone()), *access);
            let lock_key = (if v40 { op.u64("locker.open_owner.lock_owner.clientid") } else { open_key.0 }, op.bytes("locker.open_owner.lock_owner.owner"));
            if v40 {
                self.owner_seqid(&open_key, op.u32("locker.open_owner.open_seqid"))?;
                self.lock_seqid(&lock_key, op.u32("locker.open_owner.lock_seqid"))?;
            }
            if (range.2 == k("WRITE_LT") || range.2 == k("WRITEW_LT")) && access & 2 == 0 {
                return fail("NFS4ERR_OPENMODE");
            }
            let existing = self.states.iter().find(|(_, s)| matches!(&s.kind, StateKind::Lock { node, clientid, owner, .. } if *node == file && (*clientid, owner) == (lock_key.0, &lock_key.1))).map(|(other, _)| *other);
            (lock_key, existing)
        } else {
            let (_, other) = op.stateid("locker.lock_owner.lock_stateid");
            let Some(StateEntry { kind: StateKind::Lock { node, clientid, owner, .. }, .. }) = self.states.get(&other) else {
                return fail("NFS4ERR_BAD_STATEID");
            };
            if *node != file {
                return fail("NFS4ERR_BAD_STATEID");
            }
            let lock_key = (*clientid, owner.clone());
            if v40 {
                self.lock_seqid(&lock_key, op.u32("locker.lock_owner.lock_seqid"))?;
            }
            (lock_key, Some(other))
        };
        // A reclaim is for the grace period, and nothing else is.
        if op.bool("reclaim") != self.knobs.grace {
            return fail(if self.knobs.grace { "NFS4ERR_GRACE" } else { "NFS4ERR_NO_GRACE" });
        }
        if let Some(denied) = self.conflict(file, &lock_key, range) {
            return Err((k("NFS4ERR_DENIED"), denied));
        }
        let stateid = match existing {
            Some(other) => {
                let entry = self.states.get_mut(&other).expect("found above");
                if let StateKind::Lock { ranges, .. } = &mut entry.kind {
                    ranges.push(range);
                }
                entry.seqid += 1;
                (entry.seqid, other)
            },
            None => self.new_state(b'L', StateKind::Lock { node: file, clientid: lock_key.0, owner: lock_key.1, ranges: vec![range] }),
        };
        ctx.current_stateid = Some(stateid);
        Ok(W::new().stateid(stateid.0, &stateid.1).done())
    }

    fn locku(&mut self, ctx: &Ctx, op: &Op<'_>) -> OpRes {
        let file = self.cur_file(ctx)?;
        let (_, other) = op.stateid("lock_stateid");
        let Some(StateEntry { kind: StateKind::Lock { node, clientid, owner, .. }, .. }) = self.states.get(&other) else {
            return fail("NFS4ERR_BAD_STATEID");
        };
        if *node != file {
            return fail("NFS4ERR_BAD_STATEID");
        }
        let key = (*clientid, owner.clone());
        if ctx.minor == 0 {
            self.lock_seqid(&key, op.u32("seqid"))?;
        }
        let (offset, length) = (op.u64("offset"), op.u64("length"));
        let entry = self.states.get_mut(&other).expect("found above");
        if let StateKind::Lock { ranges, .. } = &mut entry.kind {
            ranges.retain(|r| (r.0, r.1) != (offset, length));
        }
        entry.seqid += 1;
        Ok(W::new().stateid(entry.seqid, &other).done())
    }
}

impl StateKind {
    /// The client a piece of state belongs to.
    pub fn clientid(&self) -> Option<u64> {
        match self {
            Self::Open { clientid, .. } | Self::Lock { clientid, .. } | Self::Deleg { clientid, .. } | Self::DirDeleg { clientid, .. } | Self::Layout { clientid, .. } => Some(*clientid),
            Self::Copy { .. } | Self::CopyNotify { .. } => None,
        }
    }
}
