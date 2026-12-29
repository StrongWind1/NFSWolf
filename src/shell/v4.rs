//! NFSv4 backend for the unified shell.
//!
//! Implements `ShellOps` over a pooled `Nfs4Client`, giving the v4 shell all
//! 46 commands. Stateless operations (LOOKUP, GETATTR, READDIR, anonymous READ)
//! work without OPEN. WRITE goes out without an OPEN too, under the anonymous
//! stateid and then the read-bypass stateid (RFC 7530 S9.1.4.3). Only file
//! creation lazily establishes a session (SETCLIENTID + `SETCLIENTID_CONFIRM`),
//! for its OPEN(CREATE) + CLOSE.

use std::sync::Arc;

use nfs_v4::client::Nfs4Error;
use nfs_v4::wire::{ArgOp, AttrRequest, CreateType4, Fattr4, ResOpData, Stateid4};
use nfs_v4::{Nfs4FileInfo, Nfs4FileType, Nfs4Session, Nfs4Status, OpenRequest, StableHow4};
use onc_xdr::Pack;

use crate::proto::nfs4::{Nfs4Client, PooledNfs4 as _};

use super::ops::{CredCache, Identity, IoSizes, ObservedIdentities, ReadReply, ShellDeviceType, ShellEntry, ShellFileInfo, ShellFileType, ShellHandle, ShellOps, WriteReply, observe_entries, try_with_escalation, utf8_name};
#[cfg(target_os = "linux")]
use super::ops::{ShellFsStat, ShellSetAttr};

/// Global counter for unique NFSv4 client names (prevents SETCLIENTID collisions).
static V4_INSTANCE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// NFSv4 backend wrapping a pooled `Nfs4Client` with lazy session establishment.
///
/// READ uses the anonymous stateid and WRITE the anonymous or read-bypass
/// stateid, so neither needs an OPEN -- on a server that allows it. Some do
/// not: a server with mandatory share reservations answers `NFS4ERR_LOCKED`.
/// In NFSv4.1 and 4.2 a file can be opened by its handle, so there such a
/// server gets a real open, kept in [`FileOpens`]. Creating a file lazily
/// creates an `Nfs4Session` on first use for the OPEN(CREATE) +
/// `OPEN_CONFIRM` + CLOSE it needs.
pub(crate) struct V4Ops {
    client: Arc<Nfs4Client>,
    /// Lazily initialized session for the stateful `OPEN/OPEN_CONFIRM/CLOSE` of file creation.
    session: tokio::sync::Mutex<Option<Nfs4Session>>,
    cred_cache: CredCache,
    /// Unique instance ID to prevent SETCLIENTID collisions between ephemeral
    /// ops instances created by the FUSE credential ladder.
    instance_id: u64,
    /// The server's maxread / maxwrite, from the first GETATTR that reports
    /// them; see `V3Ops`'s field of the same name for why one value serves the
    /// session.
    io_sizes: std::sync::OnceLock<IoSizes>,
    /// Opens held for a server that will not do I/O without one.
    opens: Arc<FileOpens>,
}

/// Most opens [`FileOpens`] holds at once. The oldest is closed to make
/// room; all of them go when the session's client ID is destroyed.
const MAX_FILE_OPENS: usize = 16;

/// The open-owner name the cached opens are made under. In a session it
/// labels the owner and nothing more (RFC 8881 sec. 8.13).
const FILE_OPENS_OWNER: &str = "nfswolf-io";

/// One open [`FileOpens`] holds: whose it is, and of what.
struct HeldOpen {
    fh: Vec<u8>,
    uid: u32,
    gid: u32,
    open: nfs_v4::OpenState,
    /// The client it was opened through, to close it as the same identity.
    client: Nfs4Client,
}

/// Opens kept for a server that serves READ and WRITE only under one.
///
/// The shell's I/O is by file handle and offset, with several calls in
/// flight for one file, so an open cannot be made and closed around each
/// call: closing one would take the stateid from under the others (a server
/// keeps one open per owner and file). The open is made once and kept, per
/// file and identity, and closed when it is the oldest of too many or when
/// the shell or mount ends ([`close_all`](Self::close_all)): an open left
/// behind keeps its share reservation on the server until the lease runs
/// out, and keeps the client ID from being destroyed.
#[derive(Default)]
pub(crate) struct FileOpens {
    /// The server has refused a special stateid once; do not ask again.
    needed: std::sync::atomic::AtomicBool,
    held: tokio::sync::Mutex<std::collections::VecDeque<HeldOpen>>,
}

impl FileOpens {
    fn needed(&self) -> bool {
        self.needed.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether `e` is a server saying a special stateid will not do, in a
    /// minor version where the answer is to open the file by its handle.
    fn asks_for_open<E>(&self, client: &Nfs4Client, e: &Nfs4Error<E>) -> bool {
        let asks = client.minor_version() >= nfs_v4::MinorVersion::V41 && matches!(e.nfs_status(), Some(Nfs4Status::Locked | Nfs4Status::Openmode | Nfs4Status::BadStateid));
        if asks {
            self.needed.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        asks
    }

    /// An open of `fh` with at least `access`, as `client`'s identity: the
    /// one held, or a new one (`CLAIM_FH`, RFC 8881 sec. 18.16.3).
    async fn open_for(&self, client: &Nfs4Client, fh: &[u8], access: u32) -> anyhow::Result<nfs_v4::OpenState> {
        let (uid, gid) = (client.uid(), client.gid());
        let mut held = self.held.lock().await;
        let mine = held.iter().position(|h| h.fh == fh && (h.uid, h.gid) == (uid, gid));
        if let Some(open) = mine.and_then(|i| held.get(i)).map(|h| &h.open).filter(|open| open.share_access & access == access) {
            return Ok(open.clone());
        }
        // A second OPEN by the same owner widens the first, so ask for what
        // the held one had as well as what is wanted now.
        let had = mine.and_then(|i| held.remove(i)).map_or(0, |h| h.open.share_access);
        let owner = client.state_owner(FILE_OPENS_OWNER).await.map_err(|e| v4_err(&e))?;
        let (open, _info) = client.open(&owner, fh, OpenRequest::by_filehandle(access | had)).await.map_err(|e| v4_err(&e))?;
        let opener = client.with_credential(client.transport().credential().clone(), uid, gid);
        held.push_back(HeldOpen { fh: fh.to_vec(), uid, gid, open: open.clone(), client: opener });
        if held.len() > MAX_FILE_OPENS
            && let Some(oldest) = held.pop_front()
        {
            Self::close(&oldest).await;
        }
        Ok(open)
    }

    /// CLOSE one held open, as the identity that opened it. Best effort: a
    /// server that has already let go of it is not an error.
    async fn close(held: &HeldOpen) {
        match held.client.state_owner(FILE_OPENS_OWNER).await {
            Ok(owner) => {
                if let Err(e) = held.client.close_file(&owner, &held.open).await {
                    tracing::debug!(error = %e, "CLOSE of a held NFSv4 open failed");
                }
            },
            Err(e) => tracing::debug!(error = %e, "no owner to close a held NFSv4 open under"),
        }
    }

    /// CLOSE every held open. Call before the session is destroyed.
    pub(crate) async fn close_all(&self) {
        let held: Vec<HeldOpen> = self.held.lock().await.drain(..).collect();
        for open in &held {
            Self::close(open).await;
        }
    }

    /// Drop the open held for `fh` without closing it: the server has said
    /// its stateid is no longer good.
    async fn forget(&self, client: &Nfs4Client, fh: &[u8]) {
        let (uid, gid) = (client.uid(), client.gid());
        self.held.lock().await.retain(|h| !(h.fh == fh && (h.uid, h.gid) == (uid, gid)));
    }
}

impl V4Ops {
    pub(crate) fn new(client: Arc<Nfs4Client>) -> Self {
        Self { client, session: tokio::sync::Mutex::new(None), cred_cache: CredCache::new(), instance_id: V4_INSTANCE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed), io_sizes: std::sync::OnceLock::new(), opens: Arc::new(FileOpens::default()) }
    }

    /// The opens this backend and every identity derived from it hold, for
    /// closing them when the shell or mount ends.
    pub(crate) fn file_opens(&self) -> Arc<FileOpens> {
        Arc::clone(&self.opens)
    }

    /// The pooled client re-keyed to `id` (UID, primary GID, supplementary groups).
    fn make_v4(&self, id: &Identity) -> Nfs4Client {
        self.client.with_credential(id.credential(self.client.machinename()), id.uid, id.gid)
    }

    /// Ensure a session exists, creating one on first call.
    async fn ensure_session(&self) -> anyhow::Result<()> {
        let mut guard = self.session.lock().await;
        if guard.is_none() {
            // Each V4Ops instance uses a unique client name so ephemeral instances
            // from with_credential() get distinct server-side clientids and
            // don't stomp each other's seqid counters (NFS4ERR_BAD_SEQID).
            // In an NFSv4.1 or 4.2 session the name only labels the
            // open-owner: the client ID is the session's, there is no seqid
            // to stomp on, and no round trip is needed.
            let client_name = format!("nfswolf-{}", self.instance_id);
            let sess = self.client.state_owner(&client_name).await.map_err(|e| v4_err(&e))?;
            *guard = Some(sess);
        }
        Ok(())
    }

    /// OPEN(CREATE) + `OPEN_CONFIRM` + CLOSE on the current session.
    ///
    /// The library records each seqid-bearing reply against the session, so a
    /// COMPOUND that failed before OPEN ran (a stale directory handle, say)
    /// does not leave the client's sequence ahead of the server's (RFC 7530
    /// sec. 9.1.7). If the server says the session's sequence or clientid is
    /// no longer valid, the session is dropped and `SessionLost` returned so
    /// the caller can retry on a fresh one.
    async fn open_create(&self, dir: &ShellHandle, name: &str, mode: u32) -> anyhow::Result<OpenCreate> {
        self.ensure_session().await?;
        let mut guard = self.session.lock().await;
        let Some(session) = guard.as_ref() else {
            anyhow::bail!("session establishment failed unexpectedly");
        };
        // UNCHECKED4 create, opened for writing; the library confirms the
        // open when the server asks and records each seqid-bearing reply.
        let state = match self.client.open(session, &dir.0, OpenRequest::create(name, fattr4_new_file(mode))).await {
            Ok((state, _info)) => state,
            Err(e) if e.nfs_status().is_some_and(|status| session_lost(status.as_u32())) => {
                *guard = None;
                return Ok(OpenCreate::SessionLost);
            },
            Err(e) => return Err(v4_err(&e).context("OPEN(CREATE) failed")),
        };
        // CLOSE the open state -- it was only needed to create the file. A
        // failure is not fatal (the file exists); its outcome still moves
        // the sequence, which close_file records.
        drop(self.client.close_file(session, &state).await);
        Ok(OpenCreate::Created(ShellHandle(state.fh)))
    }
}

/// Outcome of [`V4Ops::open_create`].
enum OpenCreate {
    Created(ShellHandle),
    /// The session was refused and has been dropped; retry on a new one.
    SessionLost,
}

/// Whether a status means the session itself is unusable -- its open-owner
/// sequence is out of step, or its clientid or lease is gone -- rather than
/// that this one operation was refused.
fn session_lost(status: u32) -> bool {
    matches!(Nfs4Status::from_u32(status), Nfs4Status::BadSeqid | Nfs4Status::StaleClientid | Nfs4Status::Expired)
}

// --- Conversion helpers -----------------------------------------------------

fn v4_info(info: &Nfs4FileInfo) -> ShellFileInfo {
    ShellFileInfo {
        file_type: match info.ftype {
            Some(Nfs4FileType::Regular) => ShellFileType::Regular,
            Some(Nfs4FileType::Directory) => ShellFileType::Directory,
            Some(Nfs4FileType::Symlink) => ShellFileType::Symlink,
            Some(Nfs4FileType::BlockDev) => ShellFileType::Block,
            Some(Nfs4FileType::CharDev) => ShellFileType::Character,
            Some(Nfs4FileType::Socket) => ShellFileType::Socket,
            Some(Nfs4FileType::Fifo) => ShellFileType::Fifo,
            _ => ShellFileType::Unknown,
        },
        mode: info.mode.unwrap_or(0),
        nlink: info.numlinks.unwrap_or(1),
        uid: parse_v4_owner_id(info.owner.as_deref()),
        gid: parse_v4_owner_id(info.owner_group.as_deref()),
        size: info.size.unwrap_or(0),
        fileid: info.fileid.unwrap_or(0),
        atime_secs: info.time_access.map_or(0, |(s, _)| u64::try_from(s).unwrap_or(0)),
        #[cfg(target_os = "linux")]
        atime_nsecs: info.time_access.map_or(0, |(_, ns)| ns),
        mtime_secs: info.time_modify.map_or(0, |(s, _)| u64::try_from(s).unwrap_or(0)),
        #[cfg(target_os = "linux")]
        mtime_nsecs: info.time_modify.map_or(0, |(_, ns)| ns),
        ctime_secs: info.time_metadata.map_or(0, |(s, _)| u64::try_from(s).unwrap_or(0)),
        #[cfg(target_os = "linux")]
        ctime_nsecs: info.time_metadata.map_or(0, |(_, ns)| ns),
        used: info.size.unwrap_or(0),
        rdev: info.rawdev.unwrap_or((0, 0)),
        fsid: info.fsid.map_or(0, |(maj, _)| maj),
    }
}

/// Parse an NFSv4 `owner/owner_group` string to a numeric uid/gid.
///
/// NFSv4 uses string identities ("user@domain" or bare numeric strings).
/// Try parsing as a bare number first, then extract the user part before '@'.
/// Falls back to 65534 (nobody) on failure.
fn parse_v4_owner_id(owner: Option<&str>) -> u32 {
    owner.and_then(|s| s.parse::<u32>().ok().or_else(|| s.split('@').next().and_then(|u| u.parse().ok()))).unwrap_or(65534)
}

/// Convert an `Nfs4Error` to `anyhow::Error`, attaching `ShellError` for FUSE errno mapping.
fn v4_err<E: std::fmt::Display>(e: &Nfs4Error<E>) -> anyhow::Error {
    use crate::shell::ops::ShellError;
    match e {
        Nfs4Error::Status(status) => {
            let se: ShellError = (*status).into();
            anyhow::Error::new(se).context(format!("{e}"))
        },
        _ => anyhow::anyhow!("{e}"),
    }
}

/// Convert a raw transport error to `anyhow::Error`.
///
/// Used for `compound()` which returns `Result<CompoundRes, T::Error>` directly,
/// unlike the high-level methods which wrap in `Nfs4Error`.
fn rpc_err<E: std::fmt::Display>(e: E) -> anyhow::Error {
    anyhow::anyhow!("{e}")
}

/// Build an `Fattr4` containing only the POSIX mode bits.
///
/// Attribute 33 = word 1 bit 1 (RFC 7530 S6.2.2). The value is a u32
/// XDR-encoded into `attrvals`.
fn fattr4_with_mode(mode: u32) -> Fattr4 {
    // Word 0: nothing. Word 1: bit 1 = mode (attr 33).
    let bitmap = AttrRequest { words: vec![0, 1 << 1] };
    let mut attrvals = Vec::with_capacity(4);
    // Pack ignores the Result for a Vec writer (infallible).
    drop(mode.pack(&mut attrvals));
    Fattr4 { bitmap, attrvals }
}

/// Attributes for `create_file`: size 0 (attr 4, word 0 bit 4) and the mode
/// (attr 33, word 1 bit 1), values in bitmap order.
///
/// An UNCHECKED4 OPEN of a name that exists applies `createattrs` to the
/// existing file (RFC 7530 sec. 16.16.5), so the size truncates it: a file
/// replaced by a shorter one must not keep the old one's tail.
fn fattr4_new_file(mode: u32) -> Fattr4 {
    let bitmap = AttrRequest { words: vec![1 << 4, 1 << 1] };
    let mut attrvals = Vec::with_capacity(12);
    // Pack ignores the Result for a Vec writer (infallible).
    drop(0u64.pack(&mut attrvals));
    drop(mode.pack(&mut attrvals));
    Fattr4 { bitmap, attrvals }
}

/// Encode an XDR string (u32 length + utf8 + padding) into a buffer.
fn xdr_encode_string(buf: &mut Vec<u8>, s: &str) {
    let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
    drop(len.pack(buf));
    buf.extend_from_slice(s.as_bytes());
    let pad = (4 - (s.len() % 4)) % 4;
    buf.extend(std::iter::repeat_n(0u8, pad));
}

/// Build an `Fattr4` containing owner and/or `owner_group` strings.
///
/// NFSv4 SETATTR uses string identities for owner (attr 36, word 1 bit 4)
/// and `owner_group` (attr 37, word 1 bit 5). Numeric uid/gid are sent as
/// their decimal string representation -- knfsd accepts this form.
fn fattr4_with_owner(uid: Option<u32>, gid: Option<u32>) -> Fattr4 {
    let mut w1: u32 = 0;
    let mut attrvals = Vec::new();
    // Attributes must be encoded in bitmap order: owner (bit 4) before
    // owner_group (bit 5).
    if let Some(u) = uid {
        w1 |= 1 << 4;
        xdr_encode_string(&mut attrvals, &u.to_string());
    }
    if let Some(g) = gid {
        w1 |= 1 << 5;
        xdr_encode_string(&mut attrvals, &g.to_string());
    }
    Fattr4 { bitmap: AttrRequest { words: vec![0, w1] }, attrvals }
}

#[cfg(target_os = "linux")]
/// Build an `Fattr4` from a `ShellSetAttr` for SETATTR.
///
/// Encodes size (attr 4), mode (attr 33), owner (attr 36), `owner_group`
/// (attr 37), `time_access_set` (attr 48) and `time_modify_set` (attr 54) in
/// bitmap order.
fn shell_setattr_to_fattr4(attrs: &ShellSetAttr) -> Fattr4 {
    let mut w0: u32 = 0;
    let mut w1: u32 = 0;
    let mut attrvals = Vec::new();

    // Attributes must be encoded in strict bitmap order (word 0 first, then word 1).
    // Word 0: size (attr 4, bit 4).
    if let Some(size) = attrs.size {
        w0 |= 1 << 4;
        drop(size.pack(&mut attrvals));
    }

    // Word 1: mode (attr 33, bit 1), owner (attr 36, bit 4), owner_group (attr 37, bit 5).
    if let Some(mode) = attrs.mode {
        w1 |= 1 << 1;
        drop(mode.pack(&mut attrvals));
    }
    if let Some(uid) = attrs.uid {
        w1 |= 1 << 4;
        xdr_encode_string(&mut attrvals, &uid.to_string());
    }
    if let Some(gid) = attrs.gid {
        w1 |= 1 << 5;
        xdr_encode_string(&mut attrvals, &gid.to_string());
    }
    // time_access_set (attr 48, bit 16) and time_modify_set (attr 54, bit 22).
    if let Some(atime) = attrs.atime {
        w1 |= 1 << 16;
        pack_settime4(&mut attrvals, atime);
    }
    if let Some(mtime) = attrs.mtime {
        w1 |= 1 << 22;
        pack_settime4(&mut attrvals, mtime);
    }

    Fattr4 { bitmap: AttrRequest { words: vec![w0, w1] }, attrvals }
}

#[cfg(target_os = "linux")]
/// Encode a settime4 (RFC 7530 sec. 2.2.3): the `time_how4` discriminant,
/// followed by an nfstime4 (sec. 2.2.1) only when the client names the time.
fn pack_settime4(out: &mut Vec<u8>, time: super::ops::ShellTimeSpec) {
    match time {
        // SET_TO_SERVER_TIME4 = 0
        super::ops::ShellTimeSpec::Now => drop(0u32.pack(out)),
        // SET_TO_CLIENT_TIME4 = 1, then int64 seconds and uint32 nseconds.
        super::ops::ShellTimeSpec::At(secs, nsecs) => {
            drop(1u32.pack(out));
            drop(i64::try_from(secs).unwrap_or(i64::MAX).pack(out));
            drop(nsecs.pack(out));
        },
    }
}

// --- ShellOps implementation ------------------------------------------------

impl ShellOps for V4Ops {
    // -- Navigation --

    async fn lookup(&self, dir: &ShellHandle, name: &[u8]) -> anyhow::Result<(ShellHandle, ShellFileInfo)> {
        let name = utf8_name(name)?;
        // LOOKUP needs search permission on `dir`: escalate like any refusal.
        let dir_bytes = dir.as_bytes().to_vec();
        let (fh, info) = try_with_escalation(
            &self.identity(),
            &self.cred_cache,
            dir,
            getattr_owner_v4(&self.client, dir.as_bytes()),
            is_v4_acces,
            |id| {
                let c = self.make_v4(&id);
                let d = dir_bytes.clone();
                let name = name.to_owned();
                async move { c.lookup(&d, &name).await.map_err(|e| v4_err(&e)) }
            },
            "NFS4ERR_ACCESS: lookup denied (exhausted credential ladder)",
        )
        .await?;
        let info = v4_info(&info);
        self.observed().record([(info.uid, info.gid)]);
        Ok((ShellHandle(fh), info))
    }

    async fn lookup_path(&self, start: &ShellHandle, components: &[Vec<u8>]) -> anyhow::Result<(ShellHandle, ShellFileInfo)> {
        if components.is_empty() {
            let info = self.client.getattr(start.as_bytes()).await.map_err(|e| v4_err(&e))?;
            return Ok((start.clone(), v4_info(&info)));
        }
        // Walk component-by-component to handle ".." properly and get the
        // final attributes. A single COMPOUND with chained LOOKUPs would be
        // faster for pure-forward paths but cannot handle "..".
        let mut cur = start.clone();
        let last_idx = components.len() - 1;
        for (i, comp) in components.iter().enumerate() {
            match comp.as_slice() {
                b"." => {},
                b".." => {
                    // NFSv4 LOOKUPP to navigate to parent.
                    let ops = vec![ArgOp::Putfh(cur.0.clone()), ArgOp::Lookupp, ArgOp::Getfh, ArgOp::Getattr(AttrRequest::shell_attrs())];
                    let res = self.client.compound(ops).await.map_err(rpc_err)?;
                    if res.status != 0 {
                        anyhow::bail!("LOOKUPP failed: NFSv4 status={}", res.status);
                    }
                    let fh = match res.results.get(2).map(|op| &op.data) {
                        Some(ResOpData::Fh(fh)) => fh.clone(),
                        _ => anyhow::bail!("LOOKUPP: GETFH result missing"),
                    };
                    if i == last_idx {
                        let info = match res.results.get(3).map(|op| &op.data) {
                            Some(ResOpData::Getattr(a)) => v4_info(&Nfs4FileInfo::from(*a.clone())),
                            _ => v4_info(&Nfs4FileInfo::default()),
                        };
                        return Ok((ShellHandle(fh), info));
                    }
                    cur = ShellHandle(fh);
                },
                name => {
                    // Escalating LOOKUP, so every directory on the path gets the ladder.
                    let (fh, info) = self.lookup(&cur, name).await?;
                    if i == last_idx {
                        return Ok((fh, info));
                    }
                    cur = fh;
                },
            }
        }
        // All components were "." -- return start with fresh attrs.
        let info = self.client.getattr(cur.as_bytes()).await.map_err(|e| v4_err(&e))?;
        Ok((cur, v4_info(&info)))
    }

    async fn getattr(&self, fh: &ShellHandle) -> anyhow::Result<ShellFileInfo> {
        let info = self.client.getattr(fh.as_bytes()).await.map_err(|e| v4_err(&e))?;
        Ok(v4_info(&info))
    }

    // -- Directory listing --

    async fn list_dir(&self, dir: &ShellHandle) -> anyhow::Result<Vec<ShellEntry>> {
        let base = &self.client;
        let d = dir.clone();
        let entries = try_with_escalation(
            &self.identity(),
            &self.cred_cache,
            dir,
            getattr_owner_v4(base, dir.as_bytes()),
            is_v4_acces,
            |id| {
                let rd = self.make_v4(&id);
                let b = Arc::clone(base);
                let fh = d.clone();
                async move { list_dir_v4(&b, &rd, &fh).await }
            },
            "NFS4ERR_ACCESS: cannot list directory (exhausted credential ladder)",
        )
        .await?;
        observe_entries(self.observed(), &entries);
        Ok(entries)
    }

    // -- File I/O --

    async fn read_at(&self, fh: &ShellHandle, offset: u64, count: u32) -> anyhow::Result<ReadReply> {
        let handle_bytes = fh.as_bytes().to_vec();
        try_with_escalation(
            &self.identity(),
            &self.cred_cache,
            fh,
            getattr_owner_v4(&self.client, fh.as_bytes()),
            is_v4_acces,
            |id| {
                let c = self.make_v4(&id);
                let h = handle_bytes.clone();
                let opens = Arc::clone(&self.opens);
                async move { read_at_v4(&opens, &c, &h, offset, count).await }
            },
            "NFS4ERR_ACCESS: permission denied reading file chunk",
        )
        .await
    }

    async fn write_chunk(&self, fh: &ShellHandle, offset: u64, data: &[u8]) -> anyhow::Result<u32> {
        Ok(self.write_v4(fh, offset, data, StableHow4::FileSync).await?.count)
    }

    async fn write_unstable(&self, fh: &ShellHandle, offset: u64, data: &[u8]) -> anyhow::Result<WriteReply> {
        self.write_v4(fh, offset, data, StableHow4::Unstable).await
    }

    async fn io_sizes(&self, fh: &ShellHandle) -> IoSizes {
        if let Some(sizes) = self.io_sizes.get() {
            return *sizes;
        }
        // maxread / maxwrite (RFC 7530 sec. 5.8.2.16-17). A server that will
        // not report them gets the default, uncached.
        match self.client.transfer_limits(fh.as_bytes()).await {
            Ok((read, write)) => {
                let sizes = IoSizes::from_server(read, write);
                _ = self.io_sizes.set(sizes);
                sizes
            },
            Err(_) => IoSizes::DEFAULT,
        }
    }

    // -- Mutations --

    async fn create_file(&self, dir: &ShellHandle, name: &[u8], mode: u32) -> anyhow::Result<ShellHandle> {
        let name = utf8_name(name)?;
        // One retry: a lost session is replaced by a new incarnation, which
        // the server starts with a clean open-owner sequence.
        for _ in 0..2 {
            if let OpenCreate::Created(fh) = self.open_create(dir, name, mode).await? {
                return Ok(fh);
            }
        }
        anyhow::bail!("OPEN(CREATE) failed: the server rejected a newly established NFSv4 session")
    }

    async fn mkdir(&self, dir: &ShellHandle, name: &[u8], mode: u32) -> anyhow::Result<ShellHandle> {
        let name = utf8_name(name)?;
        let (fh, _) = self.client.mkdir(dir.as_bytes(), name).await.map_err(|e| v4_err(&e))?;
        // Set the requested mode -- CREATE with empty attrs leaves the server's default.
        drop(self.client.setattr(&fh, Stateid4::ANONYMOUS, fattr4_with_mode(mode)).await);
        Ok(ShellHandle(fh))
    }

    async fn remove(&self, dir: &ShellHandle, name: &[u8]) -> anyhow::Result<()> {
        let name = utf8_name(name)?;
        let _cinfo = self.client.remove(dir.as_bytes(), name).await.map_err(|e| v4_err(&e))?;
        Ok(())
    }

    async fn rmdir(&self, dir: &ShellHandle, name: &[u8]) -> anyhow::Result<()> {
        let name = utf8_name(name)?;
        // NFSv4 uses REMOVE for both files and directories (RFC 7530 S16.26).
        let _cinfo = self.client.remove(dir.as_bytes(), name).await.map_err(|e| v4_err(&e))?;
        Ok(())
    }

    async fn rename(&self, from_dir: &ShellHandle, from: &[u8], to_dir: &ShellHandle, to: &[u8]) -> anyhow::Result<()> {
        let from = utf8_name(from)?;
        let to = utf8_name(to)?;
        let _cinfo = self.client.rename(from_dir.as_bytes(), from, to_dir.as_bytes(), to).await.map_err(|e| v4_err(&e))?;
        Ok(())
    }

    async fn symlink(&self, dir: &ShellHandle, name: &[u8], target: &[u8]) -> anyhow::Result<()> {
        let name = utf8_name(name)?;
        let target = utf8_name(target)?;
        let _new = self.client.symlink(dir.as_bytes(), name, target).await.map_err(|e| v4_err(&e))?;
        Ok(())
    }

    async fn hard_link(&self, fh: &ShellHandle, dir: &ShellHandle, name: &[u8]) -> anyhow::Result<()> {
        let name = utf8_name(name)?;
        let _cinfo = self.client.link(fh.as_bytes(), dir.as_bytes(), name).await.map_err(|e| v4_err(&e))?;
        Ok(())
    }

    async fn mknod(&self, dir: &ShellHandle, name: &[u8], dev_type: ShellDeviceType, major: u32, minor: u32, mode: u32) -> anyhow::Result<ShellHandle> {
        let name = utf8_name(name)?;
        let objtype = match dev_type {
            ShellDeviceType::Char => CreateType4::Chr { specdata1: major, specdata2: minor },
            ShellDeviceType::Block => CreateType4::Blk { specdata1: major, specdata2: minor },
            #[cfg(target_os = "linux")]
            ShellDeviceType::Fifo => CreateType4::Fifo,
            #[cfg(target_os = "linux")]
            ShellDeviceType::Socket => CreateType4::Sock,
        };
        let ops = vec![ArgOp::Putfh(dir.0.clone()), ArgOp::Create { objtype, objname: name.as_bytes().to_vec(), createattrs: fattr4_with_mode(mode) }, ArgOp::Getfh];
        let res = self.client.compound(ops).await.map_err(rpc_err)?;
        if res.status != 0 {
            anyhow::bail!("CREATE(device) failed: NFSv4 status={}", res.status);
        }
        match res.results.get(2).map(|op| &op.data) {
            Some(ResOpData::Fh(fh)) => Ok(ShellHandle(fh.clone())),
            _ => anyhow::bail!("GETFH result missing after CREATE"),
        }
    }

    async fn readlink(&self, fh: &ShellHandle) -> anyhow::Result<Vec<u8>> {
        self.client.readlink(fh.as_bytes()).await.map(String::into_bytes).map_err(|e| v4_err(&e))
    }

    async fn set_mode(&self, fh: &ShellHandle, mode: u32) -> anyhow::Result<()> {
        let _attrsset = self.client.setattr(fh.as_bytes(), Stateid4::ANONYMOUS, fattr4_with_mode(mode)).await.map_err(|e| v4_err(&e))?;
        Ok(())
    }

    async fn set_owner(&self, fh: &ShellHandle, uid: Option<u32>, gid: Option<u32>) -> anyhow::Result<()> {
        let _attrsset = self.client.setattr(fh.as_bytes(), Stateid4::ANONYMOUS, fattr4_with_owner(uid, gid)).await.map_err(|e| v4_err(&e))?;
        Ok(())
    }

    // -- Identity --

    fn uid(&self) -> u32 {
        self.client.uid()
    }
    fn gid(&self) -> u32 {
        self.client.gid()
    }
    fn machinename(&self) -> &str {
        self.client.machinename()
    }

    fn identity(&self) -> Identity {
        Identity::new(self.client.uid(), self.client.gid(), &self.client.groups())
    }

    fn observed(&self) -> &ObservedIdentities {
        &self.cred_cache.observed
    }

    fn change_identity(&mut self, uid: u32, gid: u32, hostname: &str) -> anyhow::Result<()> {
        let id = self.identity().switched(uid, gid);
        self.client = Arc::new(self.client.with_credential(id.credential(hostname), uid, gid));
        *self.session.get_mut() = None;
        self.cred_cache.flush();
        Ok(())
    }

    // -- Capabilities --

    fn version_name(&self) -> &'static str {
        "NFSv4"
    }
    fn supports_mknod(&self) -> bool {
        true
    }

    fn supports_identity_change(&self) -> bool {
        true
    }

    fn commands(&self) -> &'static [&'static str] {
        crate::shell::V3V4_SHELL_COMMANDS
    }

    fn make_completer(&self) -> Box<dyn crate::shell::complete::RemoteCompleter> {
        Box::new(V4RemoteCompleter { client: Arc::clone(&self.client) })
    }

    async fn write_verifier(&self, fh: &ShellHandle) -> anyhow::Result<Option<[u8; 8]>> {
        let verf = self.client.commit(fh.as_bytes(), 0, 0).await.map_err(|e| v4_err(&e))?;
        Ok(Some(verf))
    }

    // -- FUSE-required operations --

    #[cfg(target_os = "linux")]
    async fn setattr(&self, fh: &ShellHandle, attrs: ShellSetAttr) -> anyhow::Result<ShellFileInfo> {
        let fattr = shell_setattr_to_fattr4(&attrs);
        let _attrsset = self.client.setattr(fh.as_bytes(), Stateid4::ANONYMOUS, fattr).await.map_err(|e| v4_err(&e))?;
        // Fetch fresh attrs after the change.
        let info = self.client.getattr(fh.as_bytes()).await.map_err(|e| v4_err(&e))?;
        Ok(v4_info(&info))
    }

    #[cfg(target_os = "linux")]
    async fn statfs(&self, fh: &ShellHandle) -> anyhow::Result<ShellFsStat> {
        // Request space attributes via GETATTR with bits 10-12 of word 1
        // (space_avail=42, space_free=43, space_total=44).
        let space_bitmap = AttrRequest { words: vec![0, (1 << 10) | (1 << 11) | (1 << 12)] };
        let ops = vec![ArgOp::Putfh(fh.0.clone()), ArgOp::Getattr(space_bitmap)];
        let res = self.client.compound(ops).await.map_err(rpc_err)?;
        if res.status != 0 {
            anyhow::bail!("GETATTR(space) failed: NFSv4 status={}", res.status);
        }
        let (avail, free, total) = match res.results.get(1).map(|op| &op.data) {
            Some(ResOpData::Getattr(a)) => (a.space_avail.unwrap_or(0), a.space_free.unwrap_or(0), a.space_total.unwrap_or(0)),
            _ => (0, 0, 0),
        };
        Ok(ShellFsStat { total_bytes: total, free_bytes: free, avail_bytes: avail, total_files: 0, free_files: 0, block_size: 4096 })
    }

    #[cfg(target_os = "linux")]
    async fn commit(&self, fh: &ShellHandle) -> anyhow::Result<()> {
        let _verf = self.client.commit(fh.as_bytes(), 0, 0).await.map_err(|e| v4_err(&e))?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn with_credential(&self, id: &Identity, hostname: &str) -> Self {
        let mut ops = Self::new(Arc::new(self.client.with_credential(id.credential(hostname), id.uid, id.gid)));
        ops.cred_cache = self.cred_cache.sharing_observations();
        // One set of held opens, so that one teardown closes them all.
        ops.opens = Arc::clone(&self.opens);
        ops
    }
}

impl V4Ops {
    /// WRITE with the given `stable_how4`, without an OPEN.
    ///
    /// Tries the anonymous stateid first (knfsd allows it for AUTH_SYS with
    /// `no_root_squash`). If that is rejected (`NFS4ERR_OPENMODE` etc.) it falls
    /// back to the read-bypass stateid (seqid=0xFFFFFFFF, other=0xFF), which
    /// bypasses share reservations on some servers. NFSv4.0 cannot OPEN by
    /// file handle, so there that is the best effort; NFSv4.1 and 4.2 can
    /// (`CLAIM_FH`), and a server that insists on an open gets one.
    async fn write_v4(&self, fh: &ShellHandle, offset: u64, data: &[u8], stable: StableHow4) -> anyhow::Result<WriteReply> {
        let reply = |(count, committed, writeverf): (u32, StableHow4, [u8; 8])| WriteReply { count, stable: committed != StableHow4::Unstable, verifier: Some(writeverf) };
        if !self.opens.needed() {
            let mut last_status = Nfs4Status::Ok;
            let mut asks_for_open = false;
            for stateid in [Stateid4::ANONYMOUS, Stateid4::READ_BYPASS] {
                match self.client.write_at(&fh.0, stateid, offset, stable, data).await {
                    Ok(written) => return Ok(reply(written)),
                    Err(e @ Nfs4Error::Status(status)) => {
                        last_status = status;
                        asks_for_open |= self.opens.asks_for_open(&self.client, &e);
                    },
                    Err(e) => return Err(v4_err(&e)),
                }
            }
            if !asks_for_open {
                anyhow::bail!("WRITE failed: {last_status} (server requires OPEN but file handle parent is unknown)");
            }
        }
        // Under an open, held for the calls that follow. Twice at most: an
        // open the server has forgotten is made again once.
        let mut reopened = false;
        loop {
            let open = self.opens.open_for(&self.client, &fh.0, nfs_v4::wire::OPEN4_SHARE_ACCESS_WRITE).await?;
            match self.client.write_via_open(&open, offset, stable, data).await {
                Ok(written) => return Ok(reply(written)),
                Err(Nfs4Error::Status(status)) if !reopened && status.is_stateid_error() => {
                    self.opens.forget(&self.client, &fh.0).await;
                    reopened = true;
                },
                Err(e) => return Err(v4_err(&e)),
            }
        }
    }
}

// --- Free helper functions for credential-escalated operations ---------------

fn is_v4_acces(e: &anyhow::Error) -> bool {
    let msg = format!("{e:#}");
    msg.contains("NFS4ERR_ACCESS") || msg.contains("NFS4ERR_PERM")
}

async fn getattr_owner_v4(client: &Nfs4Client, fh: &[u8]) -> Option<((u32, u32), u32)> {
    let info = client.getattr(fh).await.ok()?;
    let uid = parse_v4_owner_id(info.owner.as_deref());
    let gid = parse_v4_owner_id(info.owner_group.as_deref());
    let mode = info.mode.unwrap_or(0);
    Some(((uid, gid), mode))
}

async fn list_dir_v4(base_client: &Nfs4Client, rd_client: &Nfs4Client, dir: &ShellHandle) -> anyhow::Result<Vec<ShellEntry>> {
    let entries = rd_client.readdir_plus(dir.as_bytes()).await.map_err(|e| v4_err(&e))?;

    let dot_info = base_client.getattr(dir.as_bytes()).await.ok().map(|i| v4_info(&i));
    let mut result = vec![ShellEntry::new(b".".to_vec(), dot_info, Some(dir.clone()))];

    let dotdot_res = base_client.compound(vec![ArgOp::Putfh(dir.0.clone()), ArgOp::Lookupp, ArgOp::Getfh, ArgOp::Getattr(AttrRequest::shell_attrs())]).await;
    if let Ok(res) = dotdot_res
        && res.status == 0
    {
        let fh = res.results.get(2).and_then(|op| match &op.data {
            ResOpData::Fh(f) => Some(f.clone()),
            _ => None,
        });
        let info = res.results.get(3).and_then(|op| match &op.data {
            ResOpData::Getattr(a) => Some(v4_info(&Nfs4FileInfo::from(*a.clone()))),
            _ => None,
        });
        result.push(ShellEntry::new(b"..".to_vec(), info, fh.map(ShellHandle)));
    }

    for e in entries {
        result.push(ShellEntry::new(e.name.into_bytes(), e.info.as_ref().map(v4_info), e.fh.map(ShellHandle)));
    }
    Ok(result)
}

/// READ under the anonymous stateid, or under an open when the server will
/// have nothing else.
async fn read_at_v4(opens: &FileOpens, client: &Nfs4Client, fh: &[u8], offset: u64, count: u32) -> anyhow::Result<ReadReply> {
    if !opens.needed() {
        match client.read_chunk(fh, offset, count).await {
            Ok((data, eof)) => return Ok(ReadReply { data, eof }),
            Err(e) if opens.asks_for_open(client, &e) => {},
            Err(e) => return Err(v4_err(&e)),
        }
    }
    // Twice at most: a held open the server has forgotten -- the session was
    // replaced -- is opened again once.
    let mut reopened = false;
    loop {
        let open = opens.open_for(client, fh, nfs_v4::wire::OPEN4_SHARE_ACCESS_READ).await?;
        match client.read_via_open(&open, offset, count).await {
            Ok((data, eof)) => return Ok(ReadReply { data, eof }),
            Err(Nfs4Error::Status(status)) if !reopened && status.is_stateid_error() => {
                opens.forget(client, fh).await;
                reopened = true;
            },
            Err(e) => return Err(v4_err(&e)),
        }
    }
}

// --- Remote completion for tab-complete in the v4 shell ----------------------

struct V4RemoteCompleter {
    client: Arc<Nfs4Client>,
}

impl crate::shell::complete::RemoteCompleter for V4RemoteCompleter {
    fn list_dir_entries(&self, handle: &[u8]) -> Vec<Vec<u8>> {
        let client = Arc::clone(&self.client);
        let fh = handle.to_vec();
        tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(async move { client.list_dir(&fh).await.unwrap_or_default().into_iter().map(String::into_bytes).collect() }))
    }

    fn resolve_path(&self, start: &[u8], components: &[Vec<u8>]) -> Option<Vec<u8>> {
        let client = Arc::clone(&self.client);
        let fh = start.to_vec();
        let components: Vec<&str> = components.iter().map(|c| std::str::from_utf8(c)).collect::<Result<_, _>>().ok()?;
        tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(async move { client.lookup_from_fh(&fh, &components).await.ok() }))
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::super::ops::{ShellSetAttr, ShellTimeSpec};
    use super::shell_setattr_to_fattr4;

    #[test]
    fn setattr_encodes_times_as_settime4() {
        let attrs = ShellSetAttr { atime: Some(ShellTimeSpec::Now), mtime: Some(ShellTimeSpec::At(1, 2)), ..ShellSetAttr::default() };
        let fattr = shell_setattr_to_fattr4(&attrs);
        // time_access_set is attr 48 and time_modify_set attr 54: word 1, bits 16 and 22.
        assert_eq!(fattr.bitmap.words, vec![0, (1 << 16) | (1 << 22)]);
        // SET_TO_SERVER_TIME4 alone, then SET_TO_CLIENT_TIME4 with an nfstime4.
        let want: Vec<u8> = [&[0, 0, 0, 0][..], &[0, 0, 0, 1], &[0, 0, 0, 0, 0, 0, 0, 1], &[0, 0, 0, 2]].concat();
        assert_eq!(fattr.attrvals, want);
    }

    #[test]
    fn setattr_without_times_sets_no_time_bits() {
        let fattr = shell_setattr_to_fattr4(&ShellSetAttr { mode: Some(0o640), ..ShellSetAttr::default() });
        assert_eq!(fattr.bitmap.words, vec![0, 1 << 1]);
    }
}
