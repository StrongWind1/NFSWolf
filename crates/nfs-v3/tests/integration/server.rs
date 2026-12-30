//! An NFSv3 server in memory, behind the `RpcTransport` seam.
//!
//! The client under test calls it exactly as it would call a socket-backed
//! transport. Every request is first decoded strictly against RFC 1813's XDR
//! by the interpreter, so a call the client encodes wrongly fails the test
//! that made it, and every reply is checked the same way before the client
//! sees it. In between is a small file system with the behaviours a client
//! has to cope with switched on by [`Behaviour`]: short reads and writes,
//! paged directories, a server without READDIRPLUS, cookies that go stale.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::Mutex;

use nfs_v3::wire::{
    ACCESS3args, ACCESS3res, ACCESS3resfail, ACCESS3resok, COMMIT3args, COMMIT3res, COMMIT3resfail, COMMIT3resok, CREATE3args, CREATE3res, CREATE3resfail, CREATE3resok, FSINFO3args, FSINFO3res, FSINFO3resfail, FSINFO3resok, FSSTAT3args, FSSTAT3res, FSSTAT3resfail, FSSTAT3resok, GETATTR3args,
    GETATTR3res, GETATTR3resok, LINK3args, LINK3res, LINK3resfail, LINK3resok, LOOKUP3args, LOOKUP3res, LOOKUP3resfail, LOOKUP3resok, MKDIR3args, MKDIR3res, MKDIR3resfail, MKDIR3resok, MKNOD3args, MKNOD3res, MKNOD3resfail, MKNOD3resok, Nfs3Option, Nfs3Result, PATHCONF3args, PATHCONF3res,
    PATHCONF3resfail, PATHCONF3resok, READ3args, READ3res, READ3resfail, READ3resok, READDIR3args, READDIR3res, READDIR3resfail, READDIR3resok, READDIRPLUS3args, READDIRPLUS3res, READDIRPLUS3resfail, READDIRPLUS3resok, READLINK3args, READLINK3res, READLINK3resfail, READLINK3resok, REMOVE3args,
    REMOVE3res, REMOVE3resfail, REMOVE3resok, RENAME3args, RENAME3res, RENAME3resfail, RENAME3resok, RMDIR3args, RMDIR3res, RMDIR3resfail, RMDIR3resok, SETATTR3args, SETATTR3res, SETATTR3resfail, SETATTR3resok, SYMLINK3args, SYMLINK3res, SYMLINK3resfail, SYMLINK3resok, WRITE3args, WRITE3res,
    WRITE3resfail, WRITE3resok, cookieverf3, createhow3, dirlist3, dirlistplus3, entry3, entryplus3, fattr3, filename3, ftype3, mknoddata3, nfs_fh3, nfspath3, nfsstat3, nfstime3, post_op_attr, sattr3, set_atime, set_mtime, specdata3, stable_how, wcc_attr, wcc_data, writeverf3,
};
use onc_rpc_client::RpcTransport;
use onc_rpc_client::rpc::opaque_auth;
use onc_xdr::{List, Opaque, Pack, Unpack, Void};

use crate::spec::spec;

/// The root directory's handle.
pub const ROOT: [u8; 8] = 1u64.to_be_bytes();

/// The file system the root is on.
pub const ROOT_FSID: u64 = 7;

/// How many times the test transport sends a call again when asked to.
const RESENDS: u32 = 4;

/// What the server does that a well-behaved client must cope with.
#[derive(Clone, Copy, Debug)]
pub struct Behaviour {
    /// Whether READDIRPLUS is implemented; without it the answer is
    /// `NFS3ERR_NOTSUPP` (RFC 1813 sec. 3.3.17).
    pub readdirplus: bool,
    /// Whether READDIRPLUS entries carry attributes and a handle. A server
    /// may leave both out of any entry.
    pub plus_details: bool,
    /// Entries per directory page.
    pub page: usize,
    /// Most bytes one READ returns: a short read (sec. 3.3.6).
    pub max_read: usize,
    /// Most bytes one WRITE accepts: a short write (sec. 3.3.7).
    pub max_write: usize,
    /// How many times a continued directory listing is refused with
    /// `NFS3ERR_BAD_COOKIE`, as if the directory had changed (sec. 3.3.16).
    pub bad_cookies: u32,
    /// A name that is created as the root of another file system mounted
    /// there. READDIRPLUS sends such an entry with neither attributes nor a
    /// handle, as the Linux server does for a mount point, and LOOKUP answers
    /// with the mounted file system's root: another `fsid`.
    pub mount_point: Option<&'static str>,
    /// Whether a LOOKUP reply carries the object's attributes. They are a
    /// `post_op_attr`, which a server may leave out (sec. 3.3.3).
    pub lookup_attrs: bool,
    /// A name whose LOOKUP is refused with `NFS3ERR_ACCES`.
    pub deny_lookup: Option<&'static str>,
}

impl Default for Behaviour {
    fn default() -> Self {
        Self { readdirplus: true, plus_details: true, page: 3, max_read: usize::MAX, max_write: usize::MAX, bad_cookies: 0, mount_point: None, lookup_attrs: true, deny_lookup: None }
    }
}

enum Kind {
    Dir(BTreeMap<Vec<u8>, u64>),
    File(Vec<u8>),
    Symlink(Vec<u8>),
    Special(ftype3, specdata3),
}

struct Node {
    kind: Kind,
    parent: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    /// A logical clock: every change to the node takes a new value.
    ctime: u32,
    /// The verifier of the exclusive CREATE that made the file.
    create_verf: Option<[u8; 8]>,
    /// The file system the object is on.
    fsid: u64,
}

struct State {
    nodes: BTreeMap<u64, Node>,
    next_id: u64,
    clock: u32,
    behaviour: Behaviour,
    write_verf: [u8; 8],
    cookie_verf: [u8; 8],
    /// Calls left until one gets no reply; `None` when none is to fail.
    fail_in: Option<u32>,
    /// Calls still to be answered `NFS3ERR_JUKEBOX`.
    jukebox: u32,
    /// Whether the call being served is one of them.
    busy: bool,
    /// The sizes each directory page was asked for with: `dircount` and
    /// `maxcount` of READDIRPLUS, zero and `count` of READDIR.
    page_sizes: Vec<(u32, u32)>,
}

/// The server. Clone-free: tests hold it in an `Arc` or borrow it.
pub struct Server {
    state: Mutex<State>,
    calls: Mutex<Vec<u32>>,
}

/// The transport's error: the reply did not decode, or the test asked for a
/// call to fail.
#[derive(Debug)]
pub struct Fault(pub String);

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Fault {}

impl Server {
    pub fn new(behaviour: Behaviour) -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert(1, Node { kind: Kind::Dir(BTreeMap::new()), parent: 1, mode: 0o755, uid: 0, gid: 0, nlink: 2, ctime: 1, create_verf: None, fsid: ROOT_FSID });
        Self { state: Mutex::new(State { nodes, next_id: 2, clock: 1, behaviour, write_verf: [0x11; 8], cookie_verf: [0x22; 8], fail_in: None, jukebox: 0, busy: false, page_sizes: Vec::new() }), calls: Mutex::new(Vec::new()) }
    }

    /// The procedure numbers called so far, in order.
    pub fn calls(&self) -> Vec<u32> {
        self.calls.lock().unwrap().clone()
    }

    /// Forget the calls recorded so far.
    pub fn clear_calls(&self) {
        self.calls.lock().unwrap().clear();
    }

    /// The sizes each directory page so far was asked for with: `dircount`
    /// and `maxcount` of READDIRPLUS, zero and `count` of READDIR.
    pub fn page_sizes(&self) -> Vec<(u32, u32)> {
        self.state.lock().unwrap().page_sizes.clone()
    }

    /// Restart: unstable data is gone and the write verifier is a new one.
    pub fn restart(&self) {
        self.state.lock().unwrap().write_verf = [0x33; 8];
    }

    /// Make the next call fail in the transport, with no reply at all.
    pub fn fail_next_rpc(&self) {
        self.fail_rpc_in(1);
    }

    /// Answer the next `calls` calls with `NFS3ERR_JUKEBOX` (RFC 1813
    /// sec. 2.6): the request was started and is to be sent again later.
    pub fn jukebox(&self, calls: u32) {
        self.state.lock().unwrap().jukebox = calls;
    }

    /// Make the `calls`-th call from now fail in the transport.
    pub fn fail_rpc_in(&self, calls: u32) {
        self.state.lock().unwrap().fail_in = Some(calls);
    }

    /// Check a call against RFC 1813 and serve it: `None` when the test
    /// asked for this call to get no reply. A request or a reply the RFC's
    /// XDR does not allow fails the test here.
    fn exchange(&self, prog: u32, vers: u32, procedure: u32, args: &impl Pack) -> (String, Option<Vec<u8>>) {
        assert_eq!((prog, vers), (100_003, 3), "not a call to NFS version 3");
        let mut request = Vec::new();
        args.pack(&mut request).expect("the arguments encode");
        let p = spec().procedures().iter().find(|p| p.number == procedure).unwrap_or_else(|| panic!("procedure {procedure} is not in RFC 1813"));
        // What the client sent must be what the RFC says the procedure takes.
        if p.arg == "void" {
            assert!(request.is_empty(), "{}: arguments sent to a procedure that takes none", p.name);
        } else {
            spec().decode(&p.arg, &request).unwrap_or_else(|e| panic!("{}: the request is not a valid {}: {e}", p.name, p.arg));
        }
        self.calls.lock().unwrap().push(procedure);
        let mut state = self.state.lock().unwrap();
        if let Some(left) = state.fail_in {
            state.fail_in = (left > 1).then(|| left - 1);
            if left <= 1 {
                return (p.name.clone(), None);
            }
        }
        let reply = state.dispatch(procedure, &request);
        drop(state);
        if p.res != "void" {
            spec().decode(&p.res, &reply).unwrap_or_else(|e| panic!("{}: the server's reply is not a valid {}: {e}", p.name, p.res));
        }
        (p.name.clone(), Some(reply))
    }

    fn serve<C: Pack, R: Unpack>(&self, prog: u32, vers: u32, procedure: u32, args: &C) -> Result<R, Fault> {
        let (name, reply) = self.exchange(prog, vers, procedure, args);
        let reply = reply.ok_or_else(|| Fault("connection reset".to_owned()))?;
        let (value, used) = R::unpack(&mut Cursor::new(&reply)).map_err(|e| Fault(format!("{name}: reply does not decode: {e}")))?;
        if used == reply.len() { Ok(value) } else { Err(Fault(format!("{name}: the client left {} bytes of the reply undecoded", reply.len() - used))) }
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

    /// A transport with a resend policy: the call is made again, at once,
    /// while the client's `again` says the reply asks for that.
    async fn call_checked<C, R>(&self, prog: u32, vers: u32, procedure: u32, args: &C, again: fn(&R) -> bool) -> Result<R, Fault>
    where
        C: Pack + Send + Sync,
        R: Unpack,
    {
        for _ in 0..RESENDS {
            match self.serve(prog, vers, procedure, args) {
                Ok(reply) if again(&reply) => {},
                other => return other,
            }
        }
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

fn encode(value: &impl Pack) -> Vec<u8> {
    let mut out = Vec::new();
    value.pack(&mut out).expect("the reply encodes");
    out
}

fn args<T: Unpack>(request: &[u8]) -> T {
    T::unpack(&mut Cursor::new(request)).expect("the request decodes").0
}

fn handle(id: u64) -> nfs_fh3 {
    nfs_fh3 { data: Opaque::owned(id.to_be_bytes().to_vec()) }
}

fn time(seconds: u32) -> nfstime3 {
    nfstime3 { seconds, nseconds: 0 }
}

type Refused = nfsstat3;

impl State {
    /// The node a handle names: eight bytes, or it is not one of ours
    /// (`BADHANDLE`); a number we know, or the object is gone (`STALE`).
    fn id(&self, fh: &nfs_fh3) -> Result<u64, Refused> {
        // Every procedure resolves a handle first, so this is where a server
        // that is not ready refuses all of them alike.
        if self.busy {
            return Err(nfsstat3::NFS3ERR_JUKEBOX);
        }
        let bytes: [u8; 8] = fh.data.as_ref().try_into().map_err(|_| nfsstat3::NFS3ERR_BADHANDLE)?;
        let id = u64::from_be_bytes(bytes);
        if self.nodes.contains_key(&id) { Ok(id) } else { Err(nfsstat3::NFS3ERR_STALE) }
    }

    fn node(&self, id: u64) -> &Node {
        self.nodes.get(&id).expect("a node that exists")
    }

    fn touch(&mut self, id: u64) {
        self.clock += 1;
        let now = self.clock;
        self.nodes.get_mut(&id).expect("a node that exists").ctime = now;
    }

    fn attrs(&self, id: u64) -> fattr3 {
        let n = self.node(id);
        let (type_, size, rdev) = match &n.kind {
            Kind::Dir(entries) => (ftype3::NF3DIR, 4096 + entries.len() as u64, specdata3::default()),
            Kind::File(data) => (ftype3::NF3REG, data.len() as u64, specdata3::default()),
            Kind::Symlink(target) => (ftype3::NF3LNK, target.len() as u64, specdata3::default()),
            Kind::Special(kind, dev) => (*kind, 0, *dev),
        };
        fattr3 { type_, mode: n.mode, nlink: n.nlink, uid: n.uid, gid: n.gid, size, used: size, rdev, fsid: n.fsid, fileid: id, atime: time(n.ctime), mtime: time(n.ctime), ctime: time(n.ctime) }
    }

    fn post(&self, id: u64) -> post_op_attr {
        Nfs3Option::Some(self.attrs(id))
    }

    fn pre(&self, id: u64) -> Nfs3Option<wcc_attr> {
        let a = self.attrs(id);
        Nfs3Option::Some(wcc_attr { size: a.size, mtime: a.mtime, ctime: a.ctime })
    }

    fn dir(&self, id: u64) -> Result<&BTreeMap<Vec<u8>, u64>, Refused> {
        match &self.node(id).kind {
            Kind::Dir(entries) => Ok(entries),
            _ => Err(nfsstat3::NFS3ERR_NOTDIR),
        }
    }

    fn dir_mut(&mut self, id: u64) -> &mut BTreeMap<Vec<u8>, u64> {
        match &mut self.nodes.get_mut(&id).expect("a node that exists").kind {
            Kind::Dir(entries) => entries,
            _ => panic!("checked to be a directory"),
        }
    }

    fn child(&self, dir: u64, name: &[u8]) -> Result<u64, Refused> {
        let entries = self.dir(dir)?;
        match name {
            b"." => Ok(dir),
            b".." => Ok(self.node(dir).parent),
            _ => entries.get(name).copied().ok_or(nfsstat3::NFS3ERR_NOENT),
        }
    }

    /// Apply what a `sattr3` sets. Times are a logical clock here, so only
    /// whether they were asked for matters.
    fn apply(&mut self, id: u64, attrs: &sattr3) {
        let node = self.nodes.get_mut(&id).expect("a node that exists");
        if let Nfs3Option::Some(mode) = attrs.mode {
            node.mode = mode;
        }
        if let Nfs3Option::Some(uid) = attrs.uid {
            node.uid = uid;
        }
        if let Nfs3Option::Some(gid) = attrs.gid {
            node.gid = gid;
        }
        if let (Nfs3Option::Some(size), Kind::File(data)) = (attrs.size, &mut node.kind) {
            data.resize(size as usize, 0);
        }
        let _ = matches!(attrs.atime, set_atime::DONT_CHANGE) && matches!(attrs.mtime, set_mtime::DONT_CHANGE);
        self.touch(id);
    }

    fn add(&mut self, dir: u64, name: &[u8], kind: Kind, mode: u32) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let nlink = if matches!(kind, Kind::Dir(_)) { 2 } else { 1 };
        self.clock += 1;
        // A new object is on its directory's file system, unless its name is
        // the one that stands for a file system mounted there.
        let mounted = self.behaviour.mount_point.is_some_and(|mount| mount.as_bytes() == name);
        let fsid = if mounted { self.node(dir).fsid + 1 } else { self.node(dir).fsid };
        self.nodes.insert(id, Node { kind, parent: dir, mode, uid: 0, gid: 0, nlink, ctime: self.clock, create_verf: None, fsid });
        self.dir_mut(dir).insert(name.to_vec(), id);
        self.touch(dir);
        id
    }

    /// Where a new entry would go: the directory, checked, and the name,
    /// which must not be taken.
    fn slot(&self, dir: &nfs_fh3, name: &filename3<'_>) -> Result<u64, Refused> {
        let dir = self.id(dir)?;
        let entries = self.dir(dir)?;
        // RFC 1813 sec. 3.2: an empty name is refused with NFS3ERR_ACCES.
        if name.is_empty() {
            return Err(nfsstat3::NFS3ERR_ACCES);
        }
        if entries.contains_key(name.as_ref()) { Err(nfsstat3::NFS3ERR_EXIST) } else { Ok(dir) }
    }

    fn dispatch(&mut self, procedure: u32, request: &[u8]) -> Vec<u8> {
        self.busy = procedure != 0 && self.jukebox > 0;
        if self.busy {
            self.jukebox -= 1;
        }
        let reply = self.serve(procedure, request);
        self.busy = false;
        reply
    }

    fn serve(&mut self, procedure: u32, request: &[u8]) -> Vec<u8> {
        match procedure {
            0 => encode(&Void),
            1 => self.getattr(&args(request)),
            2 => self.setattr(&args(request)),
            3 => self.lookup(&args(request)),
            4 => self.access(&args(request)),
            5 => self.readlink(&args(request)),
            6 => self.read(&args(request)),
            7 => self.write(&args(request)),
            8 => self.create(&args(request)),
            9 => self.mkdir(&args(request)),
            10 => self.symlink(&args(request)),
            11 => self.mknod(&args(request)),
            12 => self.remove(&args(request)),
            13 => self.rmdir(&args(request)),
            14 => self.rename(&args(request)),
            15 => self.link(&args(request)),
            16 => self.readdir(&args(request)),
            17 => self.readdirplus(&args(request)),
            18 => self.fsstat(&args(request)),
            19 => self.fsinfo(&args(request)),
            20 => self.pathconf(&args(request)),
            21 => self.commit(&args(request)),
            other => panic!("procedure {other}"),
        }
    }

    fn getattr(&mut self, a: &GETATTR3args) -> Vec<u8> {
        encode(&match self.id(&a.object) {
            Ok(id) => GETATTR3res::Ok(GETATTR3resok { obj_attributes: self.attrs(id) }),
            Err(status) => GETATTR3res::Err((status, Void)),
        })
    }

    fn setattr(&mut self, a: &SETATTR3args) -> Vec<u8> {
        let id = match self.id(&a.object) {
            Ok(id) => id,
            Err(status) => return encode(&SETATTR3res::Err((status, SETATTR3resfail::default()))),
        };
        let before = self.pre(id);
        // The guard of RFC 1813 sec. 3.3.2: the caller's ctime must be ours.
        if let Nfs3Option::Some(guard) = a.guard {
            if guard != time(self.node(id).ctime) {
                return encode(&SETATTR3res::Err((nfsstat3::NFS3ERR_NOT_SYNC, SETATTR3resfail { obj_wcc: wcc_data { before, after: self.post(id) } })));
            }
        }
        self.apply(id, &a.new_attributes);
        encode(&SETATTR3res::Ok(SETATTR3resok { obj_wcc: wcc_data { before, after: self.post(id) } }))
    }

    fn lookup(&mut self, a: &LOOKUP3args<'_>) -> Vec<u8> {
        let dir = match self.id(&a.what.dir) {
            Ok(id) => id,
            Err(status) => return encode(&LOOKUP3res::Err((status, LOOKUP3resfail::default()))),
        };
        if self.behaviour.deny_lookup.is_some_and(|name| name.as_bytes() == a.what.name.as_ref()) {
            return encode(&LOOKUP3res::Err((nfsstat3::NFS3ERR_ACCES, LOOKUP3resfail { dir_attributes: self.post(dir) })));
        }
        encode(&match self.child(dir, a.what.name.as_ref()) {
            Ok(id) => LOOKUP3res::Ok(LOOKUP3resok { object: handle(id), obj_attributes: if self.behaviour.lookup_attrs { self.post(id) } else { Nfs3Option::None }, dir_attributes: self.post(dir) }),
            Err(status) => LOOKUP3res::Err((status, LOOKUP3resfail { dir_attributes: self.post(dir) })),
        })
    }

    fn access(&mut self, a: &ACCESS3args) -> Vec<u8> {
        encode(&match self.id(&a.object) {
            // Everything asked for but DELETE, so that the mask is seen to
            // be the server's answer and not the request echoed.
            Ok(id) => ACCESS3res::Ok(ACCESS3resok { obj_attributes: self.post(id), access: a.access & !nfs_v3::wire::ACCESS3_DELETE }),
            Err(status) => ACCESS3res::Err((status, ACCESS3resfail::default())),
        })
    }

    fn readlink(&mut self, a: &READLINK3args) -> Vec<u8> {
        let id = match self.id(&a.symlink) {
            Ok(id) => id,
            Err(status) => return encode(&READLINK3res::Err((status, READLINK3resfail::default()))),
        };
        encode(&match &self.node(id).kind {
            Kind::Symlink(target) => READLINK3res::Ok(READLINK3resok { symlink_attributes: self.post(id), data: nfspath3(Opaque::owned(target.clone())) }),
            _ => READLINK3res::Err((nfsstat3::NFS3ERR_INVAL, READLINK3resfail { symlink_attributes: self.post(id) })),
        })
    }

    fn read(&mut self, a: &READ3args) -> Vec<u8> {
        let id = match self.id(&a.file) {
            Ok(id) => id,
            Err(status) => return encode(&READ3res::Err((status, READ3resfail::default()))),
        };
        let Kind::File(data) = &self.node(id).kind else {
            return encode(&READ3res::Err((nfsstat3::NFS3ERR_INVAL, READ3resfail { file_attributes: self.post(id) })));
        };
        let start = (a.offset as usize).min(data.len());
        let end = start.saturating_add((a.count as usize).min(self.behaviour.max_read)).min(data.len());
        let chunk = data[start..end].to_vec();
        encode(&READ3res::Ok(READ3resok { file_attributes: self.post(id), count: chunk.len() as u32, eof: end == data.len(), data: Opaque::owned(chunk) }))
    }

    fn write(&mut self, a: &WRITE3args<'_>) -> Vec<u8> {
        let id = match self.id(&a.file) {
            Ok(id) => id,
            Err(status) => return encode(&WRITE3res::Err((status, WRITE3resfail::default()))),
        };
        let before = self.pre(id);
        assert_eq!(a.count as usize, a.data.len(), "WRITE: count is not the length of the data");
        let taken = a.data.len().min(self.behaviour.max_write);
        let Kind::File(data) = &mut self.nodes.get_mut(&id).expect("a node that exists").kind else {
            return encode(&WRITE3res::Err((nfsstat3::NFS3ERR_INVAL, WRITE3resfail { file_wcc: wcc_data { before, after: self.post(id) } })));
        };
        let start = a.offset as usize;
        if data.len() < start + taken {
            data.resize(start + taken, 0);
        }
        data[start..start + taken].copy_from_slice(&a.data[..taken]);
        self.touch(id);
        // FILE_SYNC must be answered FILE_SYNC; DATA_SYNC may be answered
        // either; UNSTABLE is left UNSTABLE here so the client must COMMIT.
        let committed = if a.stable == stable_how::UNSTABLE { stable_how::UNSTABLE } else { stable_how::FILE_SYNC };
        encode(&WRITE3res::Ok(WRITE3resok { file_wcc: wcc_data { before, after: self.post(id) }, count: taken as u32, committed, verf: writeverf3(self.write_verf) }))
    }

    fn create(&mut self, a: &CREATE3args<'_>) -> Vec<u8> {
        let refused = |state: &Self, status, dir: Option<u64>| encode(&CREATE3res::Err((status, CREATE3resfail { dir_wcc: dir.map_or_else(wcc_data::default, |d| wcc_data { before: state.pre(d), after: state.post(d) }) })));
        let dir = match self.id(&a.where_.dir) {
            Ok(id) => id,
            Err(status) => return refused(self, status, None),
        };
        let before = self.pre(dir);
        let existing = match self.child(dir, a.where_.name.as_ref()) {
            Ok(id) => Some(id),
            Err(nfsstat3::NFS3ERR_NOENT) => None,
            Err(status) => return refused(self, status, Some(dir)),
        };
        let id = match (&a.how, existing) {
            // An existing file is not an error; of the attributes only the
            // size is applied to it.
            (createhow3::UNCHECKED(attrs), Some(id)) => {
                self.apply(id, &sattr3 { size: attrs.size, ..sattr3::default() });
                id
            },
            (createhow3::GUARDED(_), Some(_)) => return refused(self, nfsstat3::NFS3ERR_EXIST, Some(dir)),
            // The same verifier again is the same request again.
            (createhow3::EXCLUSIVE(verf), Some(id)) if self.node(id).create_verf == Some(verf.0) => id,
            (createhow3::EXCLUSIVE(_), Some(_)) => return refused(self, nfsstat3::NFS3ERR_EXIST, Some(dir)),
            (createhow3::UNCHECKED(attrs) | createhow3::GUARDED(attrs), None) => {
                let id = self.add(dir, a.where_.name.as_ref(), Kind::File(Vec::new()), 0o644);
                self.apply(id, attrs);
                id
            },
            (createhow3::EXCLUSIVE(verf), None) => {
                let id = self.add(dir, a.where_.name.as_ref(), Kind::File(Vec::new()), 0);
                self.nodes.get_mut(&id).expect("just added").create_verf = Some(verf.0);
                id
            },
            _ => panic!("a createmode3 the RFC does not define"),
        };
        encode(&CREATE3res::Ok(CREATE3resok { obj: Nfs3Option::Some(handle(id)), obj_attributes: self.post(id), dir_wcc: wcc_data { before, after: self.post(dir) } }))
    }

    fn mkdir(&mut self, a: &MKDIR3args<'_>) -> Vec<u8> {
        let dir = match self.slot(&a.where_.dir, &a.where_.name) {
            Ok(dir) => dir,
            Err(status) => return encode(&MKDIR3res::Err((status, MKDIR3resfail::default()))),
        };
        let before = self.pre(dir);
        let id = self.add(dir, a.where_.name.as_ref(), Kind::Dir(BTreeMap::new()), 0o755);
        self.apply(id, &a.attributes);
        // No handle in the reply: the server may leave it out, and the
        // client then has to LOOKUP (RFC 1813 sec. 2.6, post_op_fh3).
        encode(&MKDIR3res::Ok(MKDIR3resok { obj: Nfs3Option::None, obj_attributes: self.post(id), dir_wcc: wcc_data { before, after: self.post(dir) } }))
    }

    fn symlink(&mut self, a: &SYMLINK3args<'_>) -> Vec<u8> {
        let dir = match self.slot(&a.where_.dir, &a.where_.name) {
            Ok(dir) => dir,
            Err(status) => return encode(&SYMLINK3res::Err((status, SYMLINK3resfail::default()))),
        };
        let before = self.pre(dir);
        let id = self.add(dir, a.where_.name.as_ref(), Kind::Symlink(a.symlink.symlink_data.as_ref().to_vec()), 0o777);
        encode(&SYMLINK3res::Ok(SYMLINK3resok { obj: Nfs3Option::Some(handle(id)), obj_attributes: self.post(id), dir_wcc: wcc_data { before, after: self.post(dir) } }))
    }

    fn mknod(&mut self, a: &MKNOD3args<'_>) -> Vec<u8> {
        let dir = match self.slot(&a.where_.dir, &a.where_.name) {
            Ok(dir) => dir,
            Err(status) => return encode(&MKNOD3res::Err((status, MKNOD3resfail::default()))),
        };
        let before = self.pre(dir);
        let (kind, attrs) = match &a.what {
            mknoddata3::NF3CHR(d) => (Kind::Special(ftype3::NF3CHR, d.spec), d.dev_attributes),
            mknoddata3::NF3BLK(d) => (Kind::Special(ftype3::NF3BLK, d.spec), d.dev_attributes),
            mknoddata3::NF3SOCK(attrs) => (Kind::Special(ftype3::NF3SOCK, specdata3::default()), *attrs),
            mknoddata3::NF3FIFO(attrs) => (Kind::Special(ftype3::NF3FIFO, specdata3::default()), *attrs),
            _ => return encode(&MKNOD3res::Err((nfsstat3::NFS3ERR_BADTYPE, MKNOD3resfail { dir_wcc: wcc_data { before, after: self.post(dir) } }))),
        };
        let id = self.add(dir, a.where_.name.as_ref(), kind, 0o600);
        self.apply(id, &attrs);
        encode(&MKNOD3res::Ok(MKNOD3resok { obj: Nfs3Option::Some(handle(id)), obj_attributes: self.post(id), dir_wcc: wcc_data { before, after: self.post(dir) } }))
    }

    /// REMOVE and RMDIR: take `name` out of `dir` if `allowed` says so.
    fn unlink(&mut self, dir: &nfs_fh3, name: &[u8], allowed: impl Fn(&Kind) -> Result<(), Refused>) -> Result<wcc_data, (Refused, wcc_data)> {
        let dir = self.id(dir).map_err(|s| (s, wcc_data::default()))?;
        let before = self.pre(dir);
        let outcome = self.child(dir, name).and_then(|id| allowed(&self.node(id).kind).map(|()| id));
        match outcome {
            Ok(id) => {
                self.dir_mut(dir).remove(name);
                let node = self.nodes.get_mut(&id).expect("a node that exists");
                node.nlink -= 1;
                if node.nlink == 0 || matches!(node.kind, Kind::Dir(_)) {
                    self.nodes.remove(&id);
                }
                self.touch(dir);
                Ok(wcc_data { before, after: self.post(dir) })
            },
            Err(status) => Err((status, wcc_data { before, after: self.post(dir) })),
        }
    }

    fn remove(&mut self, a: &REMOVE3args<'_>) -> Vec<u8> {
        encode(&match self.unlink(&a.object.dir, a.object.name.as_ref(), |kind| if matches!(kind, Kind::Dir(_)) { Err(nfsstat3::NFS3ERR_ISDIR) } else { Ok(()) }) {
            Ok(dir_wcc) => REMOVE3res::Ok(REMOVE3resok { dir_wcc }),
            Err((status, dir_wcc)) => REMOVE3res::Err((status, REMOVE3resfail { dir_wcc })),
        })
    }

    fn rmdir(&mut self, a: &RMDIR3args<'_>) -> Vec<u8> {
        let allowed = |kind: &Kind| match kind {
            Kind::Dir(entries) if entries.is_empty() => Ok(()),
            Kind::Dir(_) => Err(nfsstat3::NFS3ERR_NOTEMPTY),
            _ => Err(nfsstat3::NFS3ERR_NOTDIR),
        };
        encode(&match self.unlink(&a.object.dir, a.object.name.as_ref(), allowed) {
            Ok(dir_wcc) => RMDIR3res::Ok(RMDIR3resok { dir_wcc }),
            Err((status, dir_wcc)) => RMDIR3res::Err((status, RMDIR3resfail { dir_wcc })),
        })
    }

    fn rename(&mut self, a: &RENAME3args<'_, '_>) -> Vec<u8> {
        let moved = (|| {
            let from = self.id(&a.from.dir)?;
            let to = self.id(&a.to.dir)?;
            let id = self.child(from, a.from.name.as_ref())?;
            self.dir(to)?;
            Ok((from, to, id))
        })();
        encode(&match moved {
            Ok((from, to, id)) => {
                let (before_from, before_to) = (self.pre(from), self.pre(to));
                self.dir_mut(from).remove(a.from.name.as_ref());
                self.dir_mut(to).insert(a.to.name.as_ref().to_vec(), id);
                self.nodes.get_mut(&id).expect("a node that exists").parent = to;
                self.touch(from);
                self.touch(to);
                RENAME3res::Ok(RENAME3resok { fromdir_wcc: wcc_data { before: before_from, after: self.post(from) }, todir_wcc: wcc_data { before: before_to, after: self.post(to) } })
            },
            Err(status) => RENAME3res::Err((status, RENAME3resfail::default())),
        })
    }

    fn link(&mut self, a: &LINK3args<'_>) -> Vec<u8> {
        let linked = (|| {
            let id = self.id(&a.file)?;
            let dir = self.slot(&a.link.dir, &a.link.name)?;
            Ok((id, dir))
        })();
        encode(&match linked {
            Ok((id, dir)) => {
                let before = self.pre(dir);
                self.dir_mut(dir).insert(a.link.name.as_ref().to_vec(), id);
                self.nodes.get_mut(&id).expect("a node that exists").nlink += 1;
                self.touch(dir);
                LINK3res::Ok(LINK3resok { file_attributes: self.post(id), linkdir_wcc: wcc_data { before, after: self.post(dir) } })
            },
            Err(status) => LINK3res::Err((status, LINK3resfail::default())),
        })
    }

    /// One page of `dir` from `cookie`: (name, id, cookie) triples and
    /// whether the page reaches the end. `.` and `..` come first, as a UNIX
    /// server lists them.
    fn page(&mut self, dir: &nfs_fh3, cookie: u64, verf: cookieverf3) -> Result<(u64, Vec<(Vec<u8>, u64, u64)>, bool), (Refused, Option<u64>)> {
        let dir = self.id(dir).map_err(|s| (s, None))?;
        let entries = self.dir(dir).map_err(|s| (s, Some(dir)))?;
        // RFC 1813 sec. 3.3.16: both are 0 on the first call; after that the
        // verifier must be the one that came with the cookie.
        if cookie == 0 {
            if verf.0 != [0; 8] {
                return Err((nfsstat3::NFS3ERR_BAD_COOKIE, Some(dir)));
            }
        } else if self.behaviour.bad_cookies > 0 {
            self.behaviour.bad_cookies -= 1;
            self.cookie_verf[0] = self.cookie_verf[0].wrapping_add(1);
            return Err((nfsstat3::NFS3ERR_BAD_COOKIE, Some(dir)));
        } else if verf.0 != self.cookie_verf {
            return Err((nfsstat3::NFS3ERR_BAD_COOKIE, Some(dir)));
        }
        let mut all = vec![(b".".to_vec(), dir), (b"..".to_vec(), self.node(dir).parent)];
        all.extend(entries.iter().map(|(name, id)| (name.clone(), *id)));
        let start = cookie as usize;
        let end = (start + self.behaviour.page).min(all.len());
        let page = all.get(start..end).unwrap_or_default().iter().enumerate().map(|(i, (name, id))| (name.clone(), *id, (start + i + 1) as u64)).collect();
        Ok((dir, page, end >= all.len()))
    }

    fn readdir(&mut self, a: &READDIR3args) -> Vec<u8> {
        self.page_sizes.push((0, a.count));
        encode(&match self.page(&a.dir, a.cookie, a.cookieverf) {
            Ok((dir, page, eof)) => {
                let entries = page.into_iter().map(|(name, id, cookie)| entry3 { fileid: id, name: filename3(Opaque::owned(name)), cookie }).collect();
                READDIR3res::Ok(READDIR3resok { dir_attributes: self.post(dir), cookieverf: cookieverf3(self.cookie_verf), reply: dirlist3 { entries: List(entries), eof } })
            },
            Err((status, dir)) => READDIR3res::Err((status, READDIR3resfail { dir_attributes: dir.map_or(Nfs3Option::None, |d| self.post(d)) })),
        })
    }

    fn readdirplus(&mut self, a: &READDIRPLUS3args) -> Vec<u8> {
        self.page_sizes.push((a.dircount, a.maxcount));
        if !self.behaviour.readdirplus && !self.busy {
            return encode(&READDIRPLUS3res::Err((nfsstat3::NFS3ERR_NOTSUPP, READDIRPLUS3resfail::default())));
        }
        encode(&match self.page(&a.dir, a.cookie, a.cookieverf) {
            Ok((dir, page, eof)) => {
                let here = self.node(dir).fsid;
                let entries = page
                    .into_iter()
                    .map(|(name, id, cookie)| {
                        // An entry on another file system is a mount point,
                        // and is sent bare whatever the rest look like.
                        let details = self.behaviour.plus_details && self.node(id).fsid == here;
                        entryplus3 { fileid: id, name: filename3(Opaque::owned(name)), cookie, name_attributes: if details { self.post(id) } else { Nfs3Option::None }, name_handle: if details { Nfs3Option::Some(handle(id)) } else { Nfs3Option::None } }
                    })
                    .collect();
                READDIRPLUS3res::Ok(READDIRPLUS3resok { dir_attributes: self.post(dir), cookieverf: cookieverf3(self.cookie_verf), reply: dirlistplus3 { entries: List(entries), eof } })
            },
            Err((status, dir)) => READDIRPLUS3res::Err((status, READDIRPLUS3resfail { dir_attributes: dir.map_or(Nfs3Option::None, |d| self.post(d)) })),
        })
    }

    fn fsstat(&mut self, a: &FSSTAT3args) -> Vec<u8> {
        encode(&match self.id(&a.fsroot) {
            Ok(id) => FSSTAT3res::Ok(FSSTAT3resok { obj_attributes: self.post(id), tbytes: 1 << 30, fbytes: 1 << 29, abytes: 1 << 28, tfiles: 1000, ffiles: 900, afiles: 800, invarsec: 5 }),
            Err(status) => FSSTAT3res::Err((status, FSSTAT3resfail::default())),
        })
    }

    fn fsinfo(&mut self, a: &FSINFO3args) -> Vec<u8> {
        encode(&match self.id(&a.fsroot) {
            Ok(id) => FSINFO3res::Ok(FSINFO3resok {
                obj_attributes: self.post(id),
                rtmax: 1 << 20,
                rtpref: 1 << 16,
                rtmult: 4096,
                wtmax: 1 << 19,
                wtpref: 1 << 15,
                wtmult: 512,
                dtpref: 8192,
                maxfilesize: u64::MAX >> 1,
                time_delta: nfstime3 { seconds: 0, nseconds: 1 },
                properties: nfs_v3::wire::FSF3_LINK | nfs_v3::wire::FSF3_SYMLINK | nfs_v3::wire::FSF3_HOMOGENEOUS | nfs_v3::wire::FSF3_CANSETTIME,
            }),
            Err(status) => FSINFO3res::Err((status, FSINFO3resfail::default())),
        })
    }

    fn pathconf(&mut self, a: &PATHCONF3args) -> Vec<u8> {
        encode(&match self.id(&a.object) {
            // Four flags, no two neighbours alike, so a swap shows.
            Ok(id) => PATHCONF3res::Ok(PATHCONF3resok { obj_attributes: self.post(id), linkmax: 32_000, name_max: 255, no_trunc: true, chown_restricted: false, case_insensitive: false, case_preserving: true }),
            Err(status) => PATHCONF3res::Err((status, PATHCONF3resfail::default())),
        })
    }

    fn commit(&mut self, a: &COMMIT3args) -> Vec<u8> {
        encode(&match self.id(&a.file) {
            Ok(id) => COMMIT3res::Ok(COMMIT3resok { file_wcc: wcc_data { before: self.pre(id), after: self.post(id) }, verf: writeverf3(self.write_verf) }),
            Err(status) => COMMIT3res::Err((status, COMMIT3resfail::default())),
        })
    }
}

/// `Nfs3Result` is not exhaustive, so a reply the server builds is matched
/// through this to keep the tests free of unreachable arms.
pub fn expect_ok<T, E: std::fmt::Debug>(res: Nfs3Result<T, E>) -> T {
    res.unwrap()
}
