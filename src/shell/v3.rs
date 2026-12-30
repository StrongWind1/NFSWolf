//! NFSv3 backend for the unified shell.

use std::sync::Arc;

use nfs_v3::wire::{Nfs3Option, sattr3, set_atime, set_mtime, stable_how};
use nfs_v3::{DEFAULT_DIR_PAGE, Nfs3Fault, SpecialFile};

use crate::proto::nfs3::types::{DirEntryPlus, FileAttrs, FileHandle, FileType};
use crate::proto::nfs3::{Nfs3Client, PooledNfs3 as _};

use super::ops::{CredCache, Identity, IoSizes, MAX_IO_SIZE, ObservedIdentities, ReadReply, ShellDeviceType, ShellEntry, ShellError, ShellFileInfo, ShellFileType, ShellHandle, ShellOps, WriteReply, observe_entries, try_with_escalation};
#[cfg(target_os = "linux")]
use super::ops::{ShellFsStat, ShellSetAttr, ShellTimeSpec};
use super::transfer;

/// NFSv3 backend wrapping a pooled `Nfs3Client` with credential escalation.
pub(crate) struct V3Ops {
    pub nfs3: Arc<Nfs3Client>,
    cred_cache: CredCache,
    /// The server's transfer sizes, from the first FSINFO that answers. One
    /// value per session: the limits belong to the server's RPC layer, which
    /// knfsd shares across every export, and a READ larger than a filesystem
    /// allows is answered short rather than refused.
    io_sizes: std::sync::OnceLock<IoSizes>,
    /// The reply size to ask for per page of a directory listing, from the
    /// same FSINFO.
    dir_page: std::sync::OnceLock<u32>,
    /// The LOOKUPs in flight that complete listings: one for each entry a
    /// listing left without attributes or a handle.
    lookups: transfer::Budget,
}

impl V3Ops {
    pub(crate) fn new(nfs3: Arc<Nfs3Client>) -> Self {
        let lookups = transfer::per_entry_budget(nfs3.transport().paced());
        Self { nfs3, cred_cache: CredCache::new(), io_sizes: std::sync::OnceLock::new(), dir_page: std::sync::OnceLock::new(), lookups }
    }

    /// The pooled client re-keyed to `id` (UID, primary GID, supplementary groups).
    fn make_v3(&self, id: &Identity) -> Nfs3Client {
        self.nfs3.with_credential(id.credential(self.nfs3.machinename()), id.uid, id.gid)
    }

    /// The transfer sizes and the directory page size, from FSINFO
    /// (RFC 1813 sec. 3.3.19).
    ///
    /// A server that refuses FSINFO gets the defaults, uncached, so a later
    /// call may still learn the real sizes.
    async fn limits(&self, fh: &ShellHandle) -> (IoSizes, u32) {
        if let (Some(sizes), Some(page)) = (self.io_sizes.get(), self.dir_page.get()) {
            return (*sizes, *page);
        }
        let Ok(info) = self.nfs3.info_fs(&to_v3_fh(fh)).await else {
            // The page size is settled all the same: a walk lists many
            // directories, and must not ask again before each of them.
            _ = self.dir_page.set(DEFAULT_DIR_PAGE);
            return (IoSizes::DEFAULT, DEFAULT_DIR_PAGE);
        };
        tracing::debug!(rtmax = info.rtmax, rtpref = info.rtpref, wtmax = info.wtmax, wtpref = info.wtpref, dtpref = info.dtpref, "FSINFO");
        // The preferred size, never above the maximum.
        let sizes = IoSizes::from_server(preferred_within_max(info.rtpref, info.rtmax), preferred_within_max(info.wtpref, info.wtmax));
        let page = dir_page_from(info.dtpref, info.rtmax);
        _ = self.io_sizes.set(sizes);
        _ = self.dir_page.set(page);
        (sizes, page)
    }
}

fn to_v3_fh(h: &ShellHandle) -> FileHandle {
    FileHandle::from_bytes(&h.0)
}

fn from_v3_fh(fh: &FileHandle) -> ShellHandle {
    ShellHandle(fh.as_bytes().to_vec())
}

fn v3_info(a: &FileAttrs) -> ShellFileInfo {
    ShellFileInfo {
        file_type: match a.file_type {
            FileType::Regular => ShellFileType::Regular,
            FileType::Directory => ShellFileType::Directory,
            FileType::Block => ShellFileType::Block,
            FileType::Character => ShellFileType::Character,
            FileType::Symlink => ShellFileType::Symlink,
            FileType::Socket => ShellFileType::Socket,
            FileType::Fifo => ShellFileType::Fifo,
            _ => ShellFileType::Unknown,
        },
        mode: a.mode,
        nlink: a.nlink,
        uid: a.uid,
        gid: a.gid,
        size: a.size,
        fileid: a.fileid,
        atime_secs: u64::from(a.atime.seconds),
        #[cfg(target_os = "linux")]
        atime_nsecs: a.atime.nseconds,
        mtime_secs: u64::from(a.mtime.seconds),
        #[cfg(target_os = "linux")]
        mtime_nsecs: a.mtime.nseconds,
        ctime_secs: u64::from(a.ctime.seconds),
        #[cfg(target_os = "linux")]
        ctime_nsecs: a.ctime.nseconds,
        used: a.used,
        rdev: a.rdev,
        fsid: a.fsid,
    }
}

/// Whether the server refused the caller: the one failure the credential
/// ladder is worth walking for.
///
/// Read from the status [`fault_to_anyhow`] put under the message, not from
/// the message: a file name or a path in an error must not be able to pass
/// for a refusal.
fn is_nfs_acces(e: &anyhow::Error) -> bool {
    matches!(e.downcast_ref::<ShellError>(), Some(ShellError::Acces | ShellError::Perm))
}

/// An NFS status as an error that says what happened and still carries the
/// status, so the ladder can tell a refusal and FUSE can answer its errno.
fn fault_to_anyhow<E: std::fmt::Display>(e: &Nfs3Fault<E>) -> anyhow::Error {
    match e.status() {
        Some(nfs_err) => {
            let se: ShellError = nfs_err.into();
            anyhow::Error::new(se).context(format!("{e}"))
        },
        None => anyhow::anyhow!("{e}"),
    }
}

impl ShellOps for V3Ops {
    async fn lookup(&self, dir: &ShellHandle, name: &[u8]) -> anyhow::Result<(ShellHandle, ShellFileInfo)> {
        // LOOKUP needs search permission on `dir`, so a directory the caller
        // cannot enter is retried through the ladder like any other refusal.
        let dir3 = to_v3_fh(dir);
        let (fh, attrs) = try_with_escalation(
            &self.identity(),
            &self.cred_cache,
            dir,
            getattr_owner(&self.nfs3, &dir3),
            is_nfs_acces,
            |id| {
                let c = self.make_v3(&id);
                let dir = dir3.clone();
                let name = name.to_owned();
                async move {
                    let (fh, attrs_opt) = c.resolve(&dir, &name).await.map_err(|e| fault_to_anyhow(&e))?;
                    let attrs = match attrs_opt {
                        Some(a) => a,
                        None => c.attrs(&fh).await.map_err(|e| fault_to_anyhow(&e))?,
                    };
                    Ok((fh, attrs))
                }
            },
            "NFS3ERR_ACCES: lookup denied (exhausted credential ladder)",
        )
        .await?;
        self.observed().record([(attrs.uid, attrs.gid)]);
        Ok((from_v3_fh(&fh), v3_info(&attrs)))
    }

    async fn lookup_path(&self, start: &ShellHandle, components: &[Vec<u8>]) -> anyhow::Result<(ShellHandle, ShellFileInfo)> {
        // One escalating LOOKUP per component, so every directory on the
        // path gets the ladder rather than only the last one. `..` goes to
        // the server like any other name (RFC 1813 sec. 3.3.3).
        let mut cur = start.clone();
        let mut info = None;
        for component in components {
            let (fh, attrs) = self.lookup(&cur, component).await?;
            cur = fh;
            info = Some(attrs);
        }
        let info = match info {
            Some(i) => i,
            None => self.getattr(&cur).await?,
        };
        Ok((cur, info))
    }

    async fn getattr(&self, fh: &ShellHandle) -> anyhow::Result<ShellFileInfo> {
        let fh3 = to_v3_fh(fh);
        let attrs = self.nfs3.attrs(&fh3).await.map_err(|e| fault_to_anyhow(&e))?;
        Ok(v3_info(&attrs))
    }

    async fn list_dir(&self, dir: &ShellHandle) -> anyhow::Result<Vec<ShellEntry>> {
        let fh3 = to_v3_fh(dir);
        let page = match self.dir_page.get() {
            Some(page) => *page,
            None => self.limits(dir).await.1,
        };
        let entries = try_with_escalation(
            &self.identity(),
            &self.cred_cache,
            dir,
            getattr_owner(&self.nfs3, &fh3),
            is_nfs_acces,
            |id| {
                let c = self.make_v3(&id).with_dir_page_size(page);
                let fh = fh3.clone();
                async move { list_dir_v3(&c, &fh, &self.lookups).await }
            },
            "NFS3ERR_ACCES: cannot list directory (exhausted credential ladder)",
        )
        .await?;
        let entries = to_shell_entries(entries);
        observe_entries(self.observed(), &entries);
        Ok(entries)
    }

    async fn read_at(&self, fh: &ShellHandle, offset: u64, count: u32) -> anyhow::Result<ReadReply> {
        let fh3 = to_v3_fh(fh);
        try_with_escalation(
            &self.identity(),
            &self.cred_cache,
            fh,
            getattr_owner(&self.nfs3, &fh3),
            is_nfs_acces,
            |id| {
                let c = self.make_v3(&id);
                let fh = fh3.clone();
                async move { read_at_v3(&c, &fh, offset, count).await }
            },
            "NFS3ERR_ACCES: permission denied reading file chunk",
        )
        .await
    }

    async fn write_chunk(&self, fh: &ShellHandle, offset: u64, data: &[u8]) -> anyhow::Result<u32> {
        let fh3 = to_v3_fh(fh);
        let ack = self.nfs3.write_at(&fh3, offset, data, stable_how::FILE_SYNC).await.map_err(|e| fault_to_anyhow(&e))?;
        Ok(ack.count)
    }

    async fn write_unstable(&self, fh: &ShellHandle, offset: u64, data: &[u8]) -> anyhow::Result<WriteReply> {
        let fh3 = to_v3_fh(fh);
        let ack = self.nfs3.write_at(&fh3, offset, data, stable_how::UNSTABLE).await.map_err(|e| fault_to_anyhow(&e))?;
        // A server may commit more durably than asked (RFC 1813 sec. 3.3.7).
        let stable = ack.committed != stable_how::UNSTABLE;
        Ok(WriteReply { count: ack.count, stable, verifier: Some(ack.verifier) })
    }

    fn paced(&self) -> bool {
        self.nfs3.transport().paced()
    }

    fn round_trip(&self) -> Option<std::time::Duration> {
        self.nfs3.transport().round_trip()
    }

    async fn io_sizes(&self, fh: &ShellHandle) -> IoSizes {
        self.limits(fh).await.0
    }

    async fn create_file(&self, dir: &ShellHandle, name: &[u8], mode: u32) -> anyhow::Result<ShellHandle> {
        if let Some(fh) = self.nfs3.create_file(&to_v3_fh(dir), name, sattr3_new_file(mode)).await.map_err(|e| fault_to_anyhow(&e))? {
            return Ok(from_v3_fh(&fh));
        }
        let (fh, _) = self.nfs3.resolve(&to_v3_fh(dir), name).await.map_err(|e| fault_to_anyhow(&e))?;
        Ok(from_v3_fh(&fh))
    }

    async fn mkdir(&self, dir: &ShellHandle, name: &[u8], mode: u32) -> anyhow::Result<ShellHandle> {
        if let Some(fh) = self.nfs3.create_dir(&to_v3_fh(dir), name, sattr3_with_mode(mode)).await.map_err(|e| fault_to_anyhow(&e))? {
            return Ok(from_v3_fh(&fh));
        }
        let (fh, _) = self.nfs3.resolve(&to_v3_fh(dir), name).await.map_err(|e| fault_to_anyhow(&e))?;
        Ok(from_v3_fh(&fh))
    }

    async fn remove(&self, dir: &ShellHandle, name: &[u8]) -> anyhow::Result<()> {
        self.nfs3.unlink(&to_v3_fh(dir), name).await.map_err(|e| fault_to_anyhow(&e))
    }

    async fn rmdir(&self, dir: &ShellHandle, name: &[u8]) -> anyhow::Result<()> {
        self.nfs3.remove_dir(&to_v3_fh(dir), name).await.map_err(|e| fault_to_anyhow(&e))
    }

    async fn rename(&self, from_dir: &ShellHandle, from: &[u8], to_dir: &ShellHandle, to: &[u8]) -> anyhow::Result<()> {
        self.nfs3.rename_entry(&to_v3_fh(from_dir), from, &to_v3_fh(to_dir), to).await.map_err(|e| fault_to_anyhow(&e))
    }

    async fn symlink(&self, dir: &ShellHandle, name: &[u8], target: &[u8]) -> anyhow::Result<()> {
        self.nfs3.create_symlink(&to_v3_fh(dir), name, target, sattr3_with_mode(0o777)).await.map_err(|e| fault_to_anyhow(&e))
    }

    async fn hard_link(&self, fh: &ShellHandle, dir: &ShellHandle, name: &[u8]) -> anyhow::Result<()> {
        self.nfs3.hard_link(&to_v3_fh(fh), &to_v3_fh(dir), name).await.map_err(|e| fault_to_anyhow(&e))
    }

    async fn mknod(&self, dir: &ShellHandle, name: &[u8], dev_type: ShellDeviceType, major: u32, minor: u32, mode: u32) -> anyhow::Result<ShellHandle> {
        let kind = match dev_type {
            ShellDeviceType::Char => SpecialFile::Character { major, minor },
            ShellDeviceType::Block => SpecialFile::Block { major, minor },
            #[cfg(target_os = "linux")]
            ShellDeviceType::Fifo => SpecialFile::Fifo,
            #[cfg(target_os = "linux")]
            ShellDeviceType::Socket => SpecialFile::Socket,
        };
        if let Some(fh) = self.nfs3.make_node(&to_v3_fh(dir), name, kind, sattr3_with_mode(mode)).await.map_err(|e| fault_to_anyhow(&e))? {
            return Ok(from_v3_fh(&fh));
        }
        // The server left the handle out of its reply; look it up.
        let (fh, _) = self.nfs3.resolve(&to_v3_fh(dir), name).await.map_err(|e| fault_to_anyhow(&e))?;
        Ok(from_v3_fh(&fh))
    }

    async fn readlink(&self, fh: &ShellHandle) -> anyhow::Result<Vec<u8>> {
        self.nfs3.read_link_raw(&to_v3_fh(fh)).await.map_err(|e| fault_to_anyhow(&e))
    }

    async fn set_mode(&self, fh: &ShellHandle, mode: u32) -> anyhow::Result<()> {
        self.nfs3.set_attrs(&to_v3_fh(fh), sattr3_with_mode(mode)).await.map(drop).map_err(|e| fault_to_anyhow(&e))
    }

    async fn set_owner(&self, fh: &ShellHandle, uid: Option<u32>, gid: Option<u32>) -> anyhow::Result<()> {
        let attrs = sattr3 { mode: Nfs3Option::None, uid: uid.map_or(Nfs3Option::None, Nfs3Option::Some), gid: gid.map_or(Nfs3Option::None, Nfs3Option::Some), size: Nfs3Option::None, atime: set_atime::DONT_CHANGE, mtime: set_mtime::DONT_CHANGE };
        self.nfs3.set_attrs(&to_v3_fh(fh), attrs).await.map(drop).map_err(|e| fault_to_anyhow(&e))
    }

    fn uid(&self) -> u32 {
        self.nfs3.uid()
    }
    fn gid(&self) -> u32 {
        self.nfs3.gid()
    }
    fn machinename(&self) -> &str {
        self.nfs3.machinename()
    }

    fn identity(&self) -> Identity {
        Identity::new(self.nfs3.uid(), self.nfs3.gid(), &self.nfs3.groups())
    }

    fn observed(&self) -> &ObservedIdentities {
        &self.cred_cache.observed
    }

    fn change_identity(&mut self, uid: u32, gid: u32, hostname: &str) -> anyhow::Result<()> {
        let id = self.identity().switched(uid, gid);
        self.nfs3 = Arc::new(self.nfs3.with_credential(id.credential(hostname), uid, gid));
        self.cred_cache.flush();
        Ok(())
    }

    fn version_name(&self) -> &'static str {
        "NFSv3"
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
        Box::new(Nfs3RemoteCompleter { nfs3: Arc::clone(&self.nfs3) })
    }

    async fn write_verifier(&self, fh: &ShellHandle) -> anyhow::Result<Option<[u8; 8]>> {
        let verf = self.nfs3.commit_verifier(&to_v3_fh(fh)).await.map_err(|e| fault_to_anyhow(&e))?;
        Ok(Some(verf))
    }

    // -- FUSE-required operations --

    #[cfg(target_os = "linux")]
    async fn setattr(&self, fh: &ShellHandle, attrs: ShellSetAttr) -> anyhow::Result<ShellFileInfo> {
        let sa = shell_setattr_to_sattr3(&attrs);
        // The reply's wcc_data carries the attributes after the change, when
        // the server chose to send them (RFC 1813 sec. 3.3.2).
        let a = match self.nfs3.set_attrs(&to_v3_fh(fh), sa).await.map_err(|e| fault_to_anyhow(&e))? {
            Some(after) => after,
            None => self.nfs3.attrs(&to_v3_fh(fh)).await.map_err(|e| fault_to_anyhow(&e))?,
        };
        Ok(v3_info(&a))
    }

    #[cfg(target_os = "linux")]
    async fn statfs(&self, fh: &ShellHandle) -> anyhow::Result<ShellFsStat> {
        let fs = self.nfs3.stat_fs(&to_v3_fh(fh)).await.map_err(|e| fault_to_anyhow(&e))?;
        Ok(ShellFsStat { total_bytes: fs.total_bytes, free_bytes: fs.free_bytes, avail_bytes: fs.avail_bytes, total_files: fs.total_files, free_files: fs.free_files, block_size: 4096 })
    }

    #[cfg(target_os = "linux")]
    async fn commit(&self, fh: &ShellHandle) -> anyhow::Result<()> {
        // The verifier matters only after unstable writes, which the
        // transfer engine checks itself; FUSE writes FILE_SYNC.
        self.nfs3.commit_range(&to_v3_fh(fh), 0, 0).await.map(drop).map_err(|e| fault_to_anyhow(&e))
    }

    #[cfg(target_os = "linux")]
    fn with_credential(&self, id: &Identity, hostname: &str) -> Self {
        let mut ops = Self::new(Arc::new(self.nfs3.with_credential(id.credential(hostname), id.uid, id.gid)));
        ops.cred_cache = self.cred_cache.sharing_observations();
        ops
    }
}

// --- Remote completion for tab-complete in the v3 shell ----------------------

struct Nfs3RemoteCompleter {
    pub nfs3: Arc<Nfs3Client>,
}

impl crate::shell::complete::RemoteCompleter for Nfs3RemoteCompleter {
    fn list_dir_entries(&self, handle: &[u8]) -> Vec<Vec<u8>> {
        let nfs3 = Arc::clone(&self.nfs3);
        let fh = FileHandle::from_bytes(handle);
        tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(async move { list_names_v3(&nfs3, &fh).await }))
    }

    fn resolve_path(&self, start: &[u8], components: &[Vec<u8>]) -> Option<Vec<u8>> {
        let nfs3 = Arc::clone(&self.nfs3);
        let mut fh = FileHandle::from_bytes(start);
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                // One LOOKUP per component, each sent whole: a component may
                // hold a `/` that the typed path wrote as an escape.
                for component in components {
                    fh = nfs3.resolve(&fh, component).await.ok()?.0;
                }
                Some(fh.as_bytes().to_vec())
            })
        })
    }
}

fn to_shell_entries(entries: Vec<DirEntryPlus>) -> Vec<ShellEntry> {
    entries.into_iter().map(|e| ShellEntry::new(e.raw_name, e.attrs.as_ref().map(v3_info), e.handle.as_ref().map(from_v3_fh))).collect()
}

/// Attributes for `create_file`: the mode, and size 0.
///
/// An UNCHECKED CREATE of a name that exists succeeds (RFC 1813 sec. 3.3.8).
/// The RFC does not say what the attributes then do to the existing file;
/// servers in the BSD and Linux tradition apply the size and nothing else, so
/// the size truncates it: a file replaced by a shorter one must not keep the
/// old one's tail.
fn sattr3_new_file(mode: u32) -> sattr3 {
    sattr3 { size: Nfs3Option::Some(0), ..sattr3_with_mode(mode) }
}

fn sattr3_with_mode(mode: u32) -> sattr3 {
    sattr3 { mode: Nfs3Option::Some(mode), uid: Nfs3Option::None, gid: Nfs3Option::None, size: Nfs3Option::None, atime: set_atime::DONT_CHANGE, mtime: set_mtime::DONT_CHANGE }
}

const MAX_DIR_ENTRIES: usize = 1_000_000;

/// List a directory with READDIRPLUS, or with READDIR where the server has
/// no READDIRPLUS, and give every entry its attributes and its handle.
///
/// READDIR gives a name and a file ID only, and READDIRPLUS may leave the
/// rest out of any entry: the Linux server does for a mount point. Each such
/// entry is looked up (`list_dir_filled`), so what is listed is what `cd`
/// and `cat` will then find.
async fn list_dir_v3(nfs3: &Nfs3Client, dir_fh: &FileHandle, lookups: &transfer::Budget) -> anyhow::Result<Vec<DirEntryPlus>> {
    let listing = nfs3.list_dir_capped(dir_fh, MAX_DIR_ENTRIES).await.map_err(|e| labelled("READDIR", &e))?;
    if listing.truncated {
        tracing::warn!(entries = listing.value.len(), "directory listing hit the entry cap; listing truncated");
    }
    let mut entries = listing.value;
    fill_entries(nfs3, dir_fh, &mut entries, lookups).await.map_err(|e| labelled("LOOKUP", &e))?;
    Ok(entries)
}

/// What completing one entry of a listing found: its handle and attributes,
/// or nothing when the server would not look it up.
type Filled = Option<(FileHandle, Option<FileAttrs>)>;

/// Complete the entries of a listing that came without attributes or
/// without a handle, several LOOKUPs at a time.
///
/// The same rules as `Nfs3Client::fill_entries`, which sends them one after
/// another: on a server without READDIRPLUS that is a round trip for every
/// name in the directory. `..` is left alone (it may name a directory
/// outside what was listed), `.` is `dir` itself, and what LOOKUP says
/// replaces what the listing said -- for a mount point the two describe
/// different objects. An entry the server refuses to look up stays bare.
async fn fill_entries(nfs3: &Nfs3Client, dir: &FileHandle, entries: &mut [DirEntryPlus], lookups: &transfer::Budget) -> Result<(), Nfs3Fault<onc_rpc_client::RpcError>> {
    let mut calls = Vec::new();
    for (index, e) in entries.iter().enumerate() {
        if (e.attrs.is_none() || e.handle.is_none()) && e.raw_name != b".." {
            calls.push(fill_entry(nfs3, dir, index, &e.raw_name, lookups));
        }
    }
    let found = transfer::run_concurrently(transfer::MAX_PIPELINE_DEPTH, calls).await;
    for (index, filled) in found {
        if let (Some((fh, attrs)), Some(entry)) = (filled?, entries.get_mut(index)) {
            entry.attrs = attrs.or(entry.attrs);
            entry.handle = Some(fh);
        }
    }
    Ok(())
}

/// The handle and attributes of entry `index` of `dir`, named `name`.
async fn fill_entry(nfs3: &Nfs3Client, dir: &FileHandle, index: usize, name: &[u8], lookups: &transfer::Budget) -> (usize, Result<Filled, Nfs3Fault<onc_rpc_client::RpcError>>) {
    (index, transfer::limited(lookups, look_up_entry(nfs3, dir, name)).await)
}

/// The handle and attributes of the entry `name` of `dir`.
async fn look_up_entry(nfs3: &Nfs3Client, dir: &FileHandle, name: &[u8]) -> Result<Filled, Nfs3Fault<onc_rpc_client::RpcError>> {
    if name == b"." {
        return match nfs3.attrs(dir).await {
            Ok(attrs) => Ok(Some((dir.clone(), Some(attrs)))),
            Err(Nfs3Fault::Status(_)) => Ok(Some((dir.clone(), None))),
            Err(e) => Err(e),
        };
    }
    let (fh, attrs) = match nfs3.resolve(dir, name).await {
        Ok(found) => found,
        Err(Nfs3Fault::Status(_)) => return Ok(None),
        Err(e) => return Err(e),
    };
    // A LOOKUP reply may leave the attributes out too.
    let attrs = match attrs {
        Some(attrs) => Some(attrs),
        None => match nfs3.attrs(&fh).await {
            Ok(attrs) => Some(attrs),
            Err(Nfs3Fault::Status(_)) => None,
            Err(e) => return Err(e),
        },
    };
    Ok(Some((fh, attrs)))
}

/// The names in a directory and nothing else, for tab completion: no LOOKUP
/// is spent on entries that came without attributes.
async fn list_names_v3(nfs3: &Nfs3Client, dir_fh: &FileHandle) -> Vec<Vec<u8>> {
    let Ok(listing) = nfs3.list_dir_capped(dir_fh, MAX_DIR_ENTRIES).await else { return Vec::new() };
    listing.value.into_iter().map(|e| e.raw_name).filter(|name| name != b"." && name != b"..").collect()
}

/// [`fault_to_anyhow`] with the procedure named in front of the message.
fn labelled<E: std::fmt::Display>(what: &str, e: &Nfs3Fault<E>) -> anyhow::Error {
    match e.status() {
        Some(nfs_err) => {
            let se: ShellError = nfs_err.into();
            anyhow::Error::new(se).context(format!("{what}: {e}"))
        },
        None => anyhow::anyhow!("{what}: {e}"),
    }
}

/// The reply size to ask for per page of a directory listing: what the
/// server prefers (`dtpref`), no more than its largest READ reply or
/// [`MAX_IO_SIZE`], and no less than was asked before the server had a say.
///
/// A page is a round trip, and a long directory is nothing but pages: at
/// 64 KiB a directory of 200,000 entries is about a thousand of them.
fn dir_page_from(dtpref: u32, rtmax: u32) -> u32 {
    let ceiling = if rtmax == 0 { MAX_IO_SIZE } else { rtmax.min(MAX_IO_SIZE) };
    dtpref.min(ceiling).max(DEFAULT_DIR_PAGE)
}

/// The preferred transfer size capped by the maximum, or whichever of the
/// two the server reported; zero means "not reported".
fn preferred_within_max(pref: u32, max: u32) -> Option<u64> {
    let size = match (pref, max) {
        (0, 0) => return None,
        (0, m) => m,
        (p, 0) => p,
        (p, m) => p.min(m),
    };
    Some(u64::from(size))
}

async fn read_at_v3(nfs3: &Nfs3Client, fh: &FileHandle, offset: u64, count: u32) -> anyhow::Result<ReadReply> {
    let chunk = nfs3.read_at(fh, offset, count).await.map_err(|e| fault_to_anyhow(&e))?;
    Ok(ReadReply { data: chunk.data, eof: chunk.eof })
}

#[cfg(target_os = "linux")]
/// Convert a `ShellSetAttr` to the NFSv3 `sattr3` wire type.
fn shell_setattr_to_sattr3(attrs: &ShellSetAttr) -> sattr3 {
    use nfs_v3::wire::nfstime3;
    let atime = match attrs.atime {
        Some(ShellTimeSpec::Now) => set_atime::SET_TO_SERVER_TIME,
        Some(ShellTimeSpec::At(s, ns)) => set_atime::SET_TO_CLIENT_TIME(nfstime3 { seconds: clamp_seconds(s), nseconds: ns }),
        None => set_atime::DONT_CHANGE,
    };
    let mtime = match attrs.mtime {
        Some(ShellTimeSpec::Now) => set_mtime::SET_TO_SERVER_TIME,
        Some(ShellTimeSpec::At(s, ns)) => set_mtime::SET_TO_CLIENT_TIME(nfstime3 { seconds: clamp_seconds(s), nseconds: ns }),
        None => set_mtime::DONT_CHANGE,
    };
    sattr3 { mode: attrs.mode.map_or(Nfs3Option::None, Nfs3Option::Some), uid: attrs.uid.map_or(Nfs3Option::None, Nfs3Option::Some), gid: attrs.gid.map_or(Nfs3Option::None, Nfs3Option::Some), size: attrs.size.map_or(Nfs3Option::None, Nfs3Option::Some), atime, mtime }
}

/// Seconds for an `nfstime3`, which holds 32 unsigned bits and so ends in
/// 2106 (RFC 1813 sec. 2.5). A later time becomes the last one it can hold,
/// not 1970.
#[cfg(target_os = "linux")]
fn clamp_seconds(seconds: u64) -> u32 {
    u32::try_from(seconds).unwrap_or(u32::MAX)
}

async fn getattr_owner(nfs3: &Nfs3Client, fh: &FileHandle) -> Option<((u32, u32), u32)> {
    let attrs = nfs3.attrs(fh).await.ok()?;
    Some(((attrs.uid, attrs.gid), attrs.mode))
}

#[cfg(test)]
mod tests {
    use nfs_v3::Nfs3Error;

    use super::*;

    type Fault = Nfs3Fault<std::io::Error>;

    /// The ladder walks on a refusal and on nothing else, and tells one by
    /// the status under the message, never by the message.
    #[test]
    fn a_refusal_is_read_from_the_status() {
        assert!(is_nfs_acces(&fault_to_anyhow(&Fault::Status(Nfs3Error::Acces))));
        assert!(is_nfs_acces(&fault_to_anyhow(&Fault::Status(Nfs3Error::Perm))));
        assert!(is_nfs_acces(&labelled("READDIR", &Fault::Status(Nfs3Error::Acces))));
        assert!(!is_nfs_acces(&fault_to_anyhow(&Fault::Status(Nfs3Error::NoEnt))));
        assert!(!is_nfs_acces(&fault_to_anyhow(&Fault::Rpc(std::io::Error::other("NFS3ERR_ACCES in a hostile server's error text")))));
        assert!(!is_nfs_acces(&anyhow::anyhow!("cannot open NFS3ERR_ACCES.txt")));
        // The message still names the status for the operator.
        assert_eq!(format!("{}", labelled("READDIR", &Fault::Status(Nfs3Error::Acces))), "READDIR: NFS3ERR_ACCES: permission denied");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_time_past_2106_is_the_last_one_not_1970() {
        assert_eq!(clamp_seconds(1_700_000_000), 1_700_000_000);
        assert_eq!(clamp_seconds(u64::from(u32::MAX)), u32::MAX);
        assert_eq!(clamp_seconds(u64::from(u32::MAX) + 1), u32::MAX);
    }
}
