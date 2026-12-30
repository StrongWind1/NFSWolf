//! NFSv2 backend for the unified shell.

use std::sync::Arc;

use nfs_v2::wire::{FHSIZE, FType, Nfs2FileAttr, Nfs2FileHandle, Nfs2SetAttr};

use crate::proto::nfs2::{Nfs2Client, PooledNfs2 as _};

use super::ops::{CredCache, Identity, IoSizes, ObservedIdentities, ReadReply, ShellDeviceType, ShellEntry, ShellFileInfo, ShellFileType, ShellHandle, ShellOps, observe_entries, try_with_escalation};
#[cfg(target_os = "linux")]
use super::ops::{ShellFsStat, ShellSetAttr, ShellTimeSpec};
use super::transfer;

/// NFSv2 backend wrapping a `Nfs2Client` over `PooledTransport`.
pub(crate) struct V2Ops {
    client: Arc<Nfs2Client>,
    cred_cache: CredCache,
    /// The LOOKUPs in flight that complete listings: NFSv2 has no
    /// READDIRPLUS, so every entry of every listing costs one.
    lookups: transfer::Budget,
}

impl V2Ops {
    pub(crate) fn new(client: Arc<Nfs2Client>) -> Self {
        let lookups = transfer::per_entry_budget(client.transport().paced());
        Self { client, cred_cache: CredCache::new(), lookups }
    }

    /// The pooled client re-keyed to `id` (UID, primary GID, supplementary groups).
    fn make_v2(&self, id: &Identity) -> Nfs2Client {
        self.client.with_credential(id.credential(self.client.machinename()), id.uid, id.gid)
    }

    /// Probe `NFSPROC_ROOT` (proc 3) -- obsolete MOUNT bypass check.
    pub(crate) async fn probe_root(&self) -> anyhow::Result<Option<ShellHandle>> {
        match self.client.root().await {
            Ok(Some(fh)) => Ok(Some(from_v2_fh(&fh))),
            Ok(None) => Ok(None),
            Err(e) => Err(anyhow::anyhow!("{e}")),
        }
    }
}

fn to_v2_fh(h: &ShellHandle) -> Nfs2FileHandle {
    let mut arr = [0u8; FHSIZE];
    let len = h.0.len().min(FHSIZE);
    #[expect(clippy::indexing_slicing, reason = "len <= FHSIZE = arr.len()")]
    {
        arr[..len].copy_from_slice(&h.0[..len]);
    }
    Nfs2FileHandle(arr)
}

fn from_v2_fh(fh: &Nfs2FileHandle) -> ShellHandle {
    ShellHandle(fh.0.to_vec())
}

fn v2_info(a: &Nfs2FileAttr) -> ShellFileInfo {
    ShellFileInfo {
        file_type: match a.ftype {
            // A FIFO has no type in NFSv2 and arrives as a character device
            // numbered all ones.
            _ if a.is_fifo() => ShellFileType::Fifo,
            FType::Regular => ShellFileType::Regular,
            FType::Directory => ShellFileType::Directory,
            FType::Block => ShellFileType::Block,
            FType::Character => ShellFileType::Character,
            FType::Symlink => ShellFileType::Symlink,
            FType::Socket => ShellFileType::Socket,
            FType::NonFile | FType::Bad | _ => ShellFileType::Unknown,
        },
        mode: a.mode,
        nlink: a.nlink,
        uid: a.uid,
        gid: a.gid,
        size: u64::from(a.size),
        fileid: u64::from(a.fileid),
        atime_secs: u64::from(a.atime.seconds),
        #[cfg(target_os = "linux")]
        atime_nsecs: a.atime.useconds.saturating_mul(1000),
        mtime_secs: u64::from(a.mtime.seconds),
        #[cfg(target_os = "linux")]
        mtime_nsecs: a.mtime.useconds.saturating_mul(1000),
        ctime_secs: u64::from(a.ctime.seconds),
        #[cfg(target_os = "linux")]
        ctime_nsecs: a.ctime.useconds.saturating_mul(1000),
        // NFSv2 reports disk usage in 512-byte blocks (RFC 1094 S2.3.5).
        used: u64::from(a.blocks) * 512,
        rdev: v2_device(a),
        fsid: u64::from(a.fsid),
    }
}

/// The major and minor numbers in an NFSv2 `rdev`.
///
/// RFC 1094 sec. 2.3.5 calls the field the device number and gives it no
/// layout. This is the Linux one (`new_decode_dev` in
/// `include/linux/kdev_t.h`): the major in bits 8 to 19 and the minor in
/// bits 0 to 7 and 20 to 31, which for numbers under 256 is also the old
/// 8-and-8 layout. Only a device has one: everything else carries all ones
/// from the Linux server.
fn v2_device(a: &Nfs2FileAttr) -> (u32, u32) {
    if !matches!(a.ftype, FType::Block | FType::Character) || a.is_fifo() {
        return (0, 0);
    }
    ((a.rdev & 0x000f_ff00) >> 8, (a.rdev & 0xff) | ((a.rdev >> 12) & 0x000f_ff00))
}

fn v2err_to_anyhow<E: std::fmt::Display>(e: &nfs_v2::Nfs2Error<E>) -> anyhow::Error {
    use crate::shell::ops::ShellError;
    match e.status() {
        Some(stat) => {
            let se: ShellError = stat.into();
            anyhow::Error::new(se).context(format!("{e}"))
        },
        None => anyhow::anyhow!("{e}"),
    }
}

impl ShellOps for V2Ops {
    async fn lookup(&self, dir: &ShellHandle, name: &[u8]) -> anyhow::Result<(ShellHandle, ShellFileInfo)> {
        // LOOKUP needs search permission on `dir`: escalate like any refusal.
        let v2dir = to_v2_fh(dir);
        let (fh, attrs) = try_with_escalation(
            &self.identity(),
            &self.cred_cache,
            dir,
            getattr_owner_v2(&self.client, &v2dir),
            is_v2_acces,
            |id| {
                let c = self.make_v2(&id);
                let name = name.to_vec();
                async move { c.lookup(&v2dir, &name).await.map_err(|e| v2err_to_anyhow(&e)) }
            },
            "NFS2ERR_ACCES: lookup denied (exhausted credential ladder)",
        )
        .await?;
        self.observed().record([(attrs.uid, attrs.gid)]);
        Ok((from_v2_fh(&fh), v2_info(&attrs)))
    }

    async fn lookup_path(&self, start: &ShellHandle, components: &[Vec<u8>]) -> anyhow::Result<(ShellHandle, ShellFileInfo)> {
        // One escalating LOOKUP per component, so every directory on the
        // path gets the ladder rather than only the last one.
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
        let attrs = self.client.getattr(&to_v2_fh(fh)).await.map_err(|e| v2err_to_anyhow(&e))?;
        Ok(v2_info(&attrs))
    }

    async fn list_dir(&self, dir: &ShellHandle) -> anyhow::Result<Vec<ShellEntry>> {
        let v2dir = to_v2_fh(dir);
        let entries = try_with_escalation(
            &self.identity(),
            &self.cred_cache,
            dir,
            getattr_owner_v2(&self.client, &v2dir),
            is_v2_acces,
            |id| {
                let c = self.make_v2(&id);
                let fh = v2dir;
                async move { list_dir_v2(&c, &fh, &self.lookups).await }
            },
            "NFS2ERR_ACCES: cannot list directory (exhausted credential ladder)",
        )
        .await?;
        observe_entries(self.observed(), &entries);
        Ok(entries)
    }

    async fn read_at(&self, fh: &ShellHandle, offset: u64, count: u32) -> anyhow::Result<ReadReply> {
        let v2fh = to_v2_fh(fh);
        try_with_escalation(
            &self.identity(),
            &self.cred_cache,
            fh,
            getattr_owner_v2(&self.client, &v2fh),
            is_v2_acces,
            |id| {
                let c = self.make_v2(&id);
                let fh = v2fh;
                async move { read_at_v2(&c, &fh, offset, count).await }
            },
            "NFS2ERR_ACCES: permission denied reading file chunk",
        )
        .await
    }

    async fn write_chunk(&self, fh: &ShellHandle, offset: u64, data: &[u8]) -> anyhow::Result<u32> {
        // NFSv2 WRITE carries at most NFS_MAXDATA bytes and has no short
        // write: it writes all of them or fails (RFC 1094 sec. 2.2.9).
        let data = data.get(..data.len().min(NFS2_MAXDATA as usize)).unwrap_or(data);
        // NFSv2 WRITE returns attrs we don't use; errors propagate via ?.
        let _ = self.client.write(&to_v2_fh(fh), v2_offset(offset)?, data.to_vec()).await.map_err(|e| v2err_to_anyhow(&e))?;
        Ok(u32::try_from(data.len()).unwrap_or(u32::MAX))
    }

    fn paced(&self) -> bool {
        self.client.transport().paced()
    }

    fn round_trip(&self) -> Option<std::time::Duration> {
        self.client.transport().round_trip()
    }

    fn io_sizes(&self, _fh: &ShellHandle) -> impl Future<Output = IoSizes> {
        std::future::ready(IoSizes { read: NFS2_MAXDATA, write: NFS2_MAXDATA })
    }

    async fn create_file(&self, dir: &ShellHandle, name: &[u8], mode: u32) -> anyhow::Result<ShellHandle> {
        // Size 0 truncates a file that already exists: CREATE applies the
        // attributes to it (RFC 1094 sec. 2.2.10).
        let attrs = Nfs2SetAttr { size: 0, ..v2_sattr_mode(mode) };
        let (fh, _) = self.client.create(&to_v2_fh(dir), name, &attrs).await.map_err(|e| v2err_to_anyhow(&e))?;
        Ok(from_v2_fh(&fh))
    }

    async fn mkdir(&self, dir: &ShellHandle, name: &[u8], mode: u32) -> anyhow::Result<ShellHandle> {
        let attrs = v2_sattr_mode(mode);
        let (fh, _) = self.client.mkdir(&to_v2_fh(dir), name, &attrs).await.map_err(|e| v2err_to_anyhow(&e))?;
        Ok(from_v2_fh(&fh))
    }

    async fn remove(&self, dir: &ShellHandle, name: &[u8]) -> anyhow::Result<()> {
        self.client.remove(&to_v2_fh(dir), name).await.map_err(|e| v2err_to_anyhow(&e))
    }

    async fn rmdir(&self, dir: &ShellHandle, name: &[u8]) -> anyhow::Result<()> {
        self.client.rmdir(&to_v2_fh(dir), name).await.map_err(|e| v2err_to_anyhow(&e))
    }

    async fn rename(&self, from_dir: &ShellHandle, from: &[u8], to_dir: &ShellHandle, to: &[u8]) -> anyhow::Result<()> {
        self.client.rename(&to_v2_fh(from_dir), from, &to_v2_fh(to_dir), to).await.map_err(|e| v2err_to_anyhow(&e))
    }

    async fn symlink(&self, dir: &ShellHandle, name: &[u8], target: &[u8]) -> anyhow::Result<()> {
        let attrs = v2_sattr_mode(0o777);
        self.client.symlink(&to_v2_fh(dir), name, target, &attrs).await.map_err(|e| v2err_to_anyhow(&e))
    }

    async fn hard_link(&self, fh: &ShellHandle, dir: &ShellHandle, name: &[u8]) -> anyhow::Result<()> {
        self.client.link(&to_v2_fh(fh), &to_v2_fh(dir), name).await.map_err(|e| v2err_to_anyhow(&e))
    }

    fn mknod(&self, _dir: &ShellHandle, _name: &[u8], _dev_type: ShellDeviceType, _major: u32, _minor: u32, _mode: u32) -> impl Future<Output = anyhow::Result<ShellHandle>> {
        // NFSv2 has no MKNOD among its procedures (RFC 1094 sec. 2.2). Carry
        // the errno beneath the message so the FUSE adapter answers ENOTSUP
        // rather than EIO.
        std::future::ready(Err(anyhow::Error::new(super::ops::ShellError::NotSupp).context("MKNOD is not supported in NFSv2")))
    }

    async fn readlink(&self, fh: &ShellHandle) -> anyhow::Result<Vec<u8>> {
        self.client.readlink_raw(&to_v2_fh(fh)).await.map_err(|e| v2err_to_anyhow(&e))
    }

    async fn set_mode(&self, fh: &ShellHandle, mode: u32) -> anyhow::Result<()> {
        // NFSv2 SETATTR returns attrs we don't use; errors propagate via ?.
        let _ = self.client.setattr(&to_v2_fh(fh), &v2_sattr_mode(mode)).await.map_err(|e| v2err_to_anyhow(&e))?;
        Ok(())
    }

    async fn set_owner(&self, fh: &ShellHandle, uid: Option<u32>, gid: Option<u32>) -> anyhow::Result<()> {
        // NFSv2 SETATTR returns attrs we don't use; errors propagate via ?.
        let _ = self.client.setattr(&to_v2_fh(fh), &v2_sattr_owner(uid, gid)).await.map_err(|e| v2err_to_anyhow(&e))?;
        Ok(())
    }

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
        self.cred_cache.flush();
        Ok(())
    }

    fn version_name(&self) -> &'static str {
        "NFSv2"
    }
    fn supports_mknod(&self) -> bool {
        false
    }

    fn supports_identity_change(&self) -> bool {
        true
    }

    fn commands(&self) -> &'static [&'static str] {
        crate::shell::V2_SHELL_COMMANDS
    }

    fn make_completer(&self) -> Box<dyn crate::shell::complete::RemoteCompleter> {
        Box::new(V2RemoteCompleter { client: Arc::clone(&self.client) })
    }

    async fn probe_root(&self) -> anyhow::Result<Option<ShellHandle>> {
        self.probe_root().await
    }

    // -- FUSE-required operations (v2 has no ACCESS or COMMIT) --

    #[cfg(target_os = "linux")]
    async fn setattr(&self, fh: &ShellHandle, attrs: ShellSetAttr) -> anyhow::Result<ShellFileInfo> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let sa = shell_setattr_to_v2(&attrs, now)?;
        let _ = self.client.setattr(&to_v2_fh(fh), &sa).await.map_err(|e| v2err_to_anyhow(&e))?;
        // Fetch fresh attrs after the change.
        let a = self.client.getattr(&to_v2_fh(fh)).await.map_err(|e| v2err_to_anyhow(&e))?;
        Ok(v2_info(&a))
    }

    #[cfg(target_os = "linux")]
    async fn statfs(&self, fh: &ShellHandle) -> anyhow::Result<ShellFsStat> {
        let fs = self.client.statfs(&to_v2_fh(fh)).await.map_err(|e| v2err_to_anyhow(&e))?;
        let bsize = u64::from(fs.bsize);
        Ok(ShellFsStat { total_bytes: u64::from(fs.blocks).saturating_mul(bsize), free_bytes: u64::from(fs.bfree).saturating_mul(bsize), avail_bytes: u64::from(fs.bavail).saturating_mul(bsize), total_files: 0, free_files: 0, block_size: fs.bsize })
    }

    #[cfg(target_os = "linux")]
    fn with_credential(&self, id: &Identity, hostname: &str) -> Self {
        let mut ops = Self::new(Arc::new(self.client.with_credential(id.credential(hostname), id.uid, id.gid)));
        ops.cred_cache = self.cred_cache.sharing_observations();
        ops
    }
}

fn v2_sattr_mode(mode: u32) -> Nfs2SetAttr {
    Nfs2SetAttr { mode, ..Nfs2SetAttr::UNCHANGED }
}

fn v2_sattr_owner(uid: Option<u32>, gid: Option<u32>) -> Nfs2SetAttr {
    use nfs_v2::wire::SATTR_UNCHANGED;
    Nfs2SetAttr { uid: uid.unwrap_or(SATTR_UNCHANGED), gid: gid.unwrap_or(SATTR_UNCHANGED), ..Nfs2SetAttr::UNCHANGED }
}

/// Convert a `ShellSetAttr` to the NFSv2 `sattr` (RFC 1094 sec. 2.3.6), in
/// which a field of all ones is left as it is.
///
/// A size the 32-bit field cannot hold is refused: sent as "unchanged" it
/// would report a truncation that did not happen. `ShellTimeSpec::Now` goes
/// out as [`Timeval::server_time`], the convention NFSv2 has in place of
/// NFSv3's `SET_TO_SERVER_TIME`, carrying this machine's clock for a server
/// that does not follow it.
///
/// [`Timeval::server_time`]: nfs_v2::wire::Timeval::server_time
#[cfg(target_os = "linux")]
fn shell_setattr_to_v2(attrs: &ShellSetAttr, now: u64) -> anyhow::Result<Nfs2SetAttr> {
    use nfs_v2::wire::{SATTR_UNCHANGED, Timeval};
    let size = match attrs.size {
        None => SATTR_UNCHANGED,
        Some(size) => u32::try_from(size).ok().filter(|&s| s != SATTR_UNCHANGED).ok_or_else(|| anyhow::Error::new(crate::shell::ops::ShellError::FBig).context(format!("a size of {size} does not fit NFSv2's 32 bits")))?,
    };
    let time = |spec: Option<ShellTimeSpec>| match spec {
        Some(ShellTimeSpec::At(seconds, nanos)) => Timeval { seconds: v2_seconds(seconds), useconds: nanos / 1000 },
        Some(ShellTimeSpec::Now) => Timeval::server_time(v2_seconds(now)),
        None => Timeval::UNCHANGED,
    };
    Ok(Nfs2SetAttr { mode: attrs.mode.unwrap_or(SATTR_UNCHANGED), uid: attrs.uid.unwrap_or(SATTR_UNCHANGED), gid: attrs.gid.unwrap_or(SATTR_UNCHANGED), size, atime: time(attrs.atime), mtime: time(attrs.mtime) })
}

/// Seconds for a `timeval`, which holds 32 unsigned bits and so ends in 2106
/// (RFC 1094 sec. 2.3.4). A later time becomes the last one `sattr` can
/// carry, which is one short of all ones: all ones means "leave as it is".
#[cfg(target_os = "linux")]
fn v2_seconds(seconds: u64) -> u32 {
    u32::try_from(seconds).unwrap_or(u32::MAX).min(u32::MAX - 1)
}

// --- Free helper functions for credential-escalated operations ---------------

/// Whether the server refused the caller: the one failure the credential
/// ladder is worth walking for.
///
/// Read from the status [`v2err_to_anyhow`] put under the message, not from
/// the message: a file name in an error must not be able to pass for a
/// refusal.
fn is_v2_acces(e: &anyhow::Error) -> bool {
    use crate::shell::ops::ShellError;
    matches!(e.downcast_ref::<ShellError>(), Some(ShellError::Acces | ShellError::Perm))
}

async fn getattr_owner_v2(client: &Nfs2Client, fh: &Nfs2FileHandle) -> Option<((u32, u32), u32)> {
    let attrs = client.getattr(fh).await.ok()?;
    Some(((attrs.uid, attrs.gid), attrs.mode))
}

/// Most entries one listing keeps; a longer directory is cut there, with a
/// warning. Every entry costs a LOOKUP: READDIR gives a name and a file ID
/// and nothing else (RFC 1094 sec. 2.2.17).
const MAX_DIR_ENTRIES: usize = 100_000;

async fn list_dir_v2(client: &Nfs2Client, dir: &Nfs2FileHandle, lookups: &transfer::Budget) -> anyhow::Result<Vec<ShellEntry>> {
    let listing = client.list_dir(dir, MAX_DIR_ENTRIES).await.map_err(|e| v2err_to_anyhow(&e))?;
    if listing.truncated {
        tracing::warn!(entries = listing.entries.len(), "directory listing ended before the server said it was complete");
    }
    // One LOOKUP per entry, several in flight: one after another, a
    // directory costs a round trip for every name in it.
    let mut calls = Vec::with_capacity(listing.entries.len());
    for e in &listing.entries {
        calls.push(transfer::limited(lookups, client.lookup(dir, &e.name)));
    }
    let looked_up = transfer::run_concurrently(transfer::MAX_PIPELINE_DEPTH, calls).await;
    let mut result = Vec::with_capacity(listing.entries.len());
    for (e, found) in listing.entries.into_iter().zip(looked_up) {
        let (info, handle) = match found {
            Ok((fh, attrs)) => (Some(v2_info(&attrs)), Some(from_v2_fh(&fh))),
            Err(_) => (None, None),
        };
        result.push(ShellEntry::new(e.name, info, handle));
    }
    Ok(result)
}

/// Largest READ or WRITE payload in NFSv2 (`NFS_MAXDATA`, RFC 1094 sec. 3.5).
const NFS2_MAXDATA: u32 = 8192;

/// An NFSv2 file offset: the protocol's offsets are 32-bit. One past them
/// is `EFBIG` to FUSE, not a failed read or write.
fn v2_offset(offset: u64) -> anyhow::Result<u32> {
    u32::try_from(offset).map_err(|_| anyhow::Error::new(crate::shell::ops::ShellError::FBig).context(format!("offset {offset} is beyond NFSv2's 32-bit file offsets")))
}

async fn read_at_v2(client: &Nfs2Client, fh: &Nfs2FileHandle, offset: u64, count: u32) -> anyhow::Result<ReadReply> {
    let (attrs, data) = client.read(fh, v2_offset(offset)?, count.min(NFS2_MAXDATA)).await.map_err(|e| v2err_to_anyhow(&e))?;
    // NFSv2 READ has no end-of-file flag, but it returns the file's current
    // attributes (RFC 1094 sec. 2.2.7), and reaching their size is the end.
    let eof = offset.saturating_add(data.len() as u64) >= u64::from(attrs.size);
    Ok(ReadReply { data, eof })
}

// --- Remote completion for tab-complete in the v2 shell ----------------------

/// The names in a directory and nothing else, for tab completion: no LOOKUP
/// is spent on them. `list_dir` bounds the listing by the entries it reads,
/// so a server that keeps sending a page of `.` and `..` cannot keep it going.
async fn v2_readdir_all_names(client: &Nfs2Client, dir: &Nfs2FileHandle) -> Vec<Vec<u8>> {
    let Ok(listing) = client.list_dir(dir, MAX_DIR_ENTRIES).await else { return Vec::new() };
    listing.entries.into_iter().map(|e| e.name).filter(|name| name != b"." && name != b"..").collect()
}

struct V2RemoteCompleter {
    client: Arc<Nfs2Client>,
}

impl crate::shell::complete::RemoteCompleter for V2RemoteCompleter {
    fn list_dir_entries(&self, handle: &[u8]) -> Vec<Vec<u8>> {
        let client = Arc::clone(&self.client);
        let fh = Nfs2FileHandle::from_bytes(handle);
        tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(async move { v2_readdir_all_names(&client, &fh).await }))
    }

    fn resolve_path(&self, start: &[u8], components: &[Vec<u8>]) -> Option<Vec<u8>> {
        let client = Arc::clone(&self.client);
        let mut fh = Nfs2FileHandle::from_bytes(start);
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                // One LOOKUP per component, each sent whole: a component may
                // hold a `/` that the typed path wrote as an escape.
                for component in components {
                    fh = client.lookup(&fh, component).await.ok()?.0;
                }
                Some(fh.0.to_vec())
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use nfs_v2::Nfs2Error;
    use nfs_v2::wire::{Nfs2Stat, Timeval};

    use super::*;
    use crate::shell::ops::ShellError;

    /// The ladder walks on a refusal and on nothing else, and tells one by
    /// the status under the message, never by the message.
    #[test]
    fn a_refusal_is_read_from_the_status() {
        type Fault = Nfs2Error<std::io::Error>;
        assert!(is_v2_acces(&v2err_to_anyhow(&Fault::Status(Nfs2Stat::Acces))));
        assert!(is_v2_acces(&v2err_to_anyhow(&Fault::Status(Nfs2Stat::Perm))));
        assert!(!is_v2_acces(&v2err_to_anyhow(&Fault::Status(Nfs2Stat::NoEnt))));
        assert!(!is_v2_acces(&v2err_to_anyhow(&Fault::Status(Nfs2Stat::Stale))));
        // A name that spells a refusal is not one.
        assert!(!is_v2_acces(&anyhow::anyhow!("lookup NFSERR_ACCES_PERM.txt: no such file")));
        assert!(!is_v2_acces(&v2err_to_anyhow(&Fault::Rpc(std::io::Error::other("ACCES PERM")))));
    }

    /// What the Linux server sends for a FIFO, a device and a plain file.
    #[test]
    fn attributes_tell_a_fifo_from_a_device() {
        use nfs_v2::wire::{FType, NFS2_FIFO_DEV, Nfs2FileAttr};
        let t = Timeval { seconds: 0, useconds: 0 };
        let attrs = |ftype, rdev| Nfs2FileAttr { ftype, mode: 0o644, nlink: 1, uid: 0, gid: 0, size: 0, blocksize: 4096, rdev, blocks: 0, fsid: 1, fileid: 2, atime: t, mtime: t, ctime: t };
        let fifo = v2_info(&attrs(FType::Character, NFS2_FIFO_DEV));
        assert_eq!((fifo.file_type, fifo.rdev), (ShellFileType::Fifo, (0, 0)));
        // /dev/null is 1:3; a minor past 255 uses the high bits.
        let null = v2_info(&attrs(FType::Character, 0x0103));
        assert_eq!((null.file_type, null.rdev), (ShellFileType::Character, (1, 3)));
        assert_eq!(v2_info(&attrs(FType::Block, (259 << 8) | 0x05 | (0x3 << 20))).rdev, (259, 0x305));
        let file = v2_info(&attrs(FType::Regular, NFS2_FIFO_DEV));
        assert_eq!((file.file_type, file.rdev), (ShellFileType::Regular, (0, 0)));
    }

    #[test]
    fn an_offset_past_32_bits_is_too_big() {
        assert_eq!(v2_offset(u64::from(u32::MAX)).expect("fits"), u32::MAX);
        let err = v2_offset(u64::from(u32::MAX) + 1).expect_err("does not fit");
        assert!(matches!(err.downcast_ref::<ShellError>(), Some(ShellError::FBig)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn setattr_maps_to_what_sattr_can_say() {
        use nfs_v2::wire::SATTR_UNCHANGED;
        const NOW: u64 = 1_800_000_000;
        // Nothing asked for changes nothing.
        assert_eq!(shell_setattr_to_v2(&ShellSetAttr::default(), NOW).expect("empty"), Nfs2SetAttr::UNCHANGED);

        // "Now" is the server-time convention carrying this machine's clock,
        // not the epoch.
        let touch = ShellSetAttr { atime: Some(ShellTimeSpec::Now), mtime: Some(ShellTimeSpec::Now), ..ShellSetAttr::default() };
        let sattr = shell_setattr_to_v2(&touch, NOW).expect("touch");
        assert_eq!(sattr.mtime, Timeval { seconds: 1_800_000_000, useconds: 1_000_000 });
        assert_eq!(sattr.atime, sattr.mtime);
        assert_eq!((sattr.mode, sattr.size), (SATTR_UNCHANGED, SATTR_UNCHANGED));

        // An explicit time is sent in microseconds; one past 2106 becomes the
        // last a timeval can carry without meaning "unchanged".
        let at = ShellSetAttr { mtime: Some(ShellTimeSpec::At(1_700_000_000, 123_456_789)), atime: Some(ShellTimeSpec::At(u64::from(u32::MAX) + 5, 0)), ..ShellSetAttr::default() };
        let sattr = shell_setattr_to_v2(&at, NOW).expect("times");
        assert_eq!(sattr.mtime, Timeval { seconds: 1_700_000_000, useconds: 123_456 });
        assert_eq!(sattr.atime, Timeval { seconds: u32::MAX - 1, useconds: 0 });

        // A size is 32 bits, and all ones is not a size.
        let truncate = |size| shell_setattr_to_v2(&ShellSetAttr { size: Some(size), ..ShellSetAttr::default() }, NOW);
        assert_eq!(truncate(0).expect("zero").size, 0);
        assert_eq!(truncate(u64::from(u32::MAX) - 1).expect("largest").size, u32::MAX - 1);
        for too_big in [u64::from(u32::MAX), u64::from(u32::MAX) + 1, u64::MAX] {
            let err = truncate(too_big).expect_err("does not fit");
            assert!(matches!(err.downcast_ref::<ShellError>(), Some(ShellError::FBig)), "{too_big}");
        }
    }
}

/// NFSv2 transfers over real RPC and TCP.
///
/// No NFSv2 server is at hand -- modern Linux kernels build knfsd without it --
/// so this runs a minimal one in-process: READ, WRITE and GETATTR on one file,
/// with a fixed delay on every call standing in for the round trip. The client
/// side is the real stack: `V2Ops`, `Nfs2Client`, `PooledTransport`, the pool,
/// and the RPC client.
#[cfg(test)]
mod wire_tests {
    #![expect(clippy::pedantic, reason = "unit test -- lints are suppressed per project policy")]

    use std::io::Cursor;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use nfs_v2::wire::{FHSIZE, FType, Nfs2FileAttr, Nfs2Stat, ReadArgs, Timeval};
    use onc_rpc_client::rpc::{msg_body, rpc_msg};
    use onc_xdr::{Opaque, Pack as _, Unpack as _};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Semaphore;

    use super::V2Ops;
    use crate::proto::auth::{AuthSys, Credential};
    use crate::proto::circuit::CircuitBreaker;
    use crate::proto::conn::ReconnectStrategy;
    use crate::proto::pool::{ConnectionPool, PoolKey};
    use crate::proto::transport::PooledTransport;
    use crate::shell::ops::ShellHandle;
    use crate::shell::transfer;
    use crate::util::stealth::StealthConfig;

    /// Delay on every call: a LAN-scale round trip.
    const LATENCY: Duration = Duration::from_millis(1);

    /// Names in the fake server's one directory.
    const LISTED: u32 = 40;

    fn attrs(size: usize) -> Nfs2FileAttr {
        let t = Timeval { seconds: 0, useconds: 0 };
        Nfs2FileAttr { ftype: FType::Regular, mode: 0o644, nlink: 1, uid: 0, gid: 0, size: u32::try_from(size).unwrap(), blocksize: 4096, rdev: 0, blocks: 0, fsid: 1, fileid: 2, atime: t, mtime: t, ctime: t }
    }

    /// Answer one NFSv2 call against `file`; returns the result body.
    fn handle(proc: u32, args: &mut Cursor<Vec<u8>>, file: &Mutex<Vec<u8>>) -> Vec<u8> {
        let mut out = Vec::new();
        let mut file = file.lock().unwrap();
        match proc {
            // READ (RFC 1094 sec. 2.2.7): status, attributes, data.
            6 => {
                let (a, _) = ReadArgs::unpack(args).unwrap();
                let start = (a.offset as usize).min(file.len());
                let end = start.saturating_add(a.count as usize).min(file.len());
                let _ = Nfs2Stat::Ok.pack(&mut out).unwrap();
                let _ = attrs(file.len()).pack(&mut out).unwrap();
                let _ = Opaque::borrowed(&file[start..end]).pack(&mut out).unwrap();
            },
            // WRITE (RFC 1094 sec. 2.2.9): handle, three offsets, data.
            8 => {
                let mut fh = [0u8; FHSIZE];
                std::io::Read::read_exact(args, &mut fh).unwrap();
                let (_begin, _) = u32::unpack(args).unwrap();
                let (offset, _) = u32::unpack(args).unwrap();
                let (_total, _) = u32::unpack(args).unwrap();
                let (data, _) = Opaque::unpack(args).unwrap();
                let (start, data) = (offset as usize, data.as_ref());
                if file.len() < start + data.len() {
                    file.resize(start + data.len(), 0);
                }
                file[start..start + data.len()].copy_from_slice(data);
                let _ = Nfs2Stat::Ok.pack(&mut out).unwrap();
                let _ = attrs(file.len()).pack(&mut out).unwrap();
            },
            // LOOKUP (RFC 1094 sec. 2.2.5): status, handle, attributes.
            4 => {
                let _ = Nfs2Stat::Ok.pack(&mut out).unwrap();
                out.extend_from_slice(&[7u8; FHSIZE]);
                let _ = attrs(1).pack(&mut out).unwrap();
            },
            // READDIR (RFC 1094 sec. 2.2.17): status, then for each entry
            // a marker, file ID, name and cookie, then no marker and
            // end-of-directory. One page of LISTED names.
            16 => {
                let _ = Nfs2Stat::Ok.pack(&mut out).unwrap();
                for i in 0..LISTED {
                    let _ = 1u32.pack(&mut out).unwrap();
                    let _ = (100 + i).pack(&mut out).unwrap();
                    let _ = Opaque::borrowed(format!("f{i:02}").as_bytes()).pack(&mut out).unwrap();
                    let _ = (i + 1).pack(&mut out).unwrap();
                }
                let _ = 0u32.pack(&mut out).unwrap();
                let _ = 1u32.pack(&mut out).unwrap();
            },
            _ => {
                let _ = Nfs2Stat::Ok.pack(&mut out).unwrap();
                let _ = attrs(file.len()).pack(&mut out).unwrap();
            },
        }
        out
    }

    /// The fake server's file, and how many calls it has had in progress at
    /// once -- the proof, independent of timing, that requests overlap.
    #[derive(Default)]
    struct Server {
        file: Mutex<Vec<u8>>,
        in_flight: AtomicUsize,
        peak: AtomicUsize,
    }

    async fn serve(mut sock: TcpStream, server: Arc<Server>) {
        loop {
            let mut header = [0u8; 4];
            if sock.read_exact(&mut header).await.is_err() {
                return;
            }
            let mut body = vec![0u8; (u32::from_be_bytes(header) & 0x7FFF_FFFF) as usize];
            if sock.read_exact(&mut body).await.is_err() {
                return;
            }
            let mut call = Cursor::new(body);
            let (msg, _) = rpc_msg::unpack(&mut call).unwrap();
            let msg_body::CALL(body) = msg.body else { return };
            let now = server.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            let _ = server.peak.fetch_max(now, Ordering::SeqCst);
            tokio::time::sleep(LATENCY).await;
            let result = handle(body.proc, &mut call, &server.file);
            let _ = server.in_flight.fetch_sub(1, Ordering::SeqCst);
            // Record mark, then REPLY, MSG_ACCEPTED, AUTH_NULL verifier,
            // SUCCESS, then the result -- in one write, as a real server
            // sends it, so Nagle's algorithm cannot hold the tail back.
            let words = [0, msg.xid, 1, 0, 0, 0, 0];
            let mut reply: Vec<u8> = words.iter().flat_map(|w: &u32| w.to_be_bytes()).collect();
            reply.extend_from_slice(&result);
            let mark = u32::try_from(reply.len() - 4).unwrap() | 0x8000_0000;
            reply[..4].copy_from_slice(&mark.to_be_bytes());
            if sock.write_all(&reply).await.is_err() {
                return;
            }
        }
    }

    async fn start(contents: Vec<u8>) -> (SocketAddr, Arc<Server>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Arc::new(Server { file: Mutex::new(contents), ..Server::default() });
        let shared = Arc::clone(&server);
        drop(tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                sock.set_nodelay(true).unwrap();
                drop(tokio::spawn(serve(sock, Arc::clone(&shared))));
            }
        }));
        (addr, server)
    }

    /// The shell's own NFSv2 backend, bound to `addr` without MOUNT.
    fn ops(addr: SocketAddr) -> V2Ops {
        let pool = Arc::new(ConnectionPool::for_parallel_transfers(transfer::MAX_PIPELINE_DEPTH, crate::proto::conn::ConnectOpts::default()));
        let key = PoolKey { host: addr, export: "/".to_owned(), uid: 0, gid: 0 };
        let transport = PooledTransport::new_direct(pool, key, Arc::new(CircuitBreaker::default_config()), StealthConfig::new(0, 0), Credential::Sys(AuthSys::new(0, 0, "test")), ReconnectStrategy::Persistent, addr.port());
        V2Ops::new(Arc::new(nfs_v2::Nfs2Client::new(transport)))
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 31 + i / 251) % 256) as u8).collect()
    }

    async fn download(ops: &V2Ops, size: u64, budget: &Semaphore) -> (Vec<u8>, Duration) {
        let fh = ShellHandle(vec![0; FHSIZE]);
        let (tx, mut rx) = tokio::sync::mpsc::channel(transfer::SINK_QUEUE);
        let started = Instant::now();
        let fetch = async move {
            let fetched = transfer::download(ops, &fh, size, transfer::stream_limit(size), &tx, None, budget).await;
            drop(tx);
            fetched
        };
        let collect = async move {
            let mut buf = Vec::new();
            while let Some(d) = rx.recv().await {
                buf.extend_from_slice(&d);
            }
            buf
        };
        let (fetched, data) = tokio::join!(fetch, collect);
        let _ = fetched.expect("download");
        (data, started.elapsed())
    }

    async fn upload(ops: &V2Ops, data: &[u8], budget: &Semaphore) -> Duration {
        let started = Instant::now();
        let _ = transfer::upload(ops, &ShellHandle(vec![0; FHSIZE]), transfer::Upload::Bytes(data), 0, None, budget).await.expect("upload");
        started.elapsed()
    }

    /// 1 MiB is 128 NFSv2 READs. One at a time -- what the shell did before --
    /// costs 128 round trips; the pipelined transfer keeps 16 in flight.
    ///
    /// The server's count of overlapping calls is the assertion that cannot
    /// flake; the timings are a loose sanity check, measured with the pool
    /// already warm so connection setup is not counted against either side.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn nfs2_download_over_rpc_is_pipelined() {
        let want = pattern(1 << 20);
        let (addr, server) = start(want.clone()).await;
        let ops = ops(addr);
        let (warm, _) = download(&ops, want.len() as u64, &transfer::single_file_budget()).await;
        assert_eq!(warm, want);
        assert_eq!(server.peak.load(Ordering::SeqCst), transfer::MAX_PIPELINE_DEPTH, "READs must overlap on the wire");

        let (sequential_data, sequential) = download(&ops, want.len() as u64, &Semaphore::new(1)).await;
        let (pipelined_data, pipelined) = download(&ops, want.len() as u64, &transfer::single_file_budget()).await;
        eprintln!("NFSv2 1 MiB get over RPC, {LATENCY:?} per call: one at a time {sequential:?}, pipelined {pipelined:?}");
        assert_eq!(sequential_data, want);
        assert_eq!(pipelined_data, want);
        assert!(pipelined * 2 < sequential, "pipelined {pipelined:?} vs one at a time {sequential:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn nfs2_upload_over_rpc_is_pipelined() {
        let data = pattern(1 << 20);
        let (addr, server) = start(Vec::new()).await;
        let ops = ops(addr);
        let _ = upload(&ops, &data, &transfer::single_file_budget()).await;
        assert_eq!(*server.file.lock().unwrap(), data);
        assert_eq!(server.peak.load(Ordering::SeqCst), transfer::MAX_PIPELINE_DEPTH, "WRITEs must overlap on the wire");

        server.file.lock().unwrap().clear();
        let sequential = upload(&ops, &data, &Semaphore::new(1)).await;
        assert_eq!(*server.file.lock().unwrap(), data);
        server.file.lock().unwrap().clear();
        let pipelined = upload(&ops, &data, &transfer::single_file_budget()).await;
        eprintln!("NFSv2 1 MiB put over RPC, {LATENCY:?} per call: one at a time {sequential:?}, pipelined {pipelined:?}");
        assert_eq!(*server.file.lock().unwrap(), data);
        assert!(pipelined * 2 < sequential, "pipelined {pipelined:?} vs one at a time {sequential:?}");
    }

    /// NFSv2 has no READDIRPLUS: a listing is a READDIR and then a LOOKUP
    /// for every name. Sent one after another they cost a round trip each.
    #[tokio::test]
    async fn nfs2_listing_looks_its_entries_up_several_at_a_time() {
        use crate::shell::ops::ShellOps as _;
        let (addr, server) = start(Vec::new()).await;
        let ops = ops(addr);
        let entries = ops.list_dir(&ShellHandle(vec![0; FHSIZE])).await.expect("list");
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        let want: Vec<String> = (0..LISTED).map(|i| format!("f{i:02}")).collect();
        assert_eq!(names, want, "in the order of the listing");
        assert!(entries.iter().all(|e| e.handle.is_some() && e.info.is_some()), "every entry was looked up");
        assert_eq!(server.peak.load(Ordering::SeqCst), transfer::MAX_PIPELINE_DEPTH, "LOOKUPs must overlap on the wire");
    }
}
