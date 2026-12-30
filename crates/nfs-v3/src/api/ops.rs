//! The domain API -- NFSv3 operations in Rust terms rather than wire terms.
//!
//! Every method here takes and returns domain types ([`FileHandle`],
//! [`FileAttrs`], `&str`) and flattens the protocol's two-level result into one
//! [`Nfs3Fault`]. The raw `Nfs3Client` methods remain available for callers who
//! need to send something the domain layer will not construct -- a malformed
//! request, an unusual flag combination, a handle built rather than looked up.
//!
//! The split matters because NFSv3 reports failure two ways: the RPC itself can
//! fail, or it can succeed and carry a protocol status. Collapsing both into
//! one opaque error would lose the distinction, and for a security tool that
//! distinction is most of the signal -- `NFS3ERR_ACCES` is a fact about the
//! export's permissions, while a connection reset is a fact about the network.

use onc_rpc_client::RpcTransport;
use onc_xdr::Opaque;

use super::{DirEntry, DirEntryPlus, FileAttrs, FileHandle, FileType, NfsTime, PathConf, SpecialFile};
use crate::error::Nfs3Error;
use crate::raw::Nfs3Client;
use crate::wire::{
    ACCESS3args, COMMIT3args, CREATE3args, FSINFO3args, FSSTAT3args, GETATTR3args, LINK3args, LOOKUP3args, MKDIR3args, MKNOD3args, Nfs3Option, Nfs3Result, PATHCONF3args, READ3args, READDIR3args, READDIRPLUS3args, READLINK3args, REMOVE3args, RENAME3args, RMDIR3args, SETATTR3args, SYMLINK3args,
    WRITE3args, cookieverf3, createhow3, createverf3, devicedata3, diropargs3, filename3, mknoddata3, nfspath3, post_op_attr, post_op_fh3, sattr3, specdata3, stable_how, symlinkdata3,
};

/// An NFSv3 operation did not succeed.
///
/// Two shapes, deliberately kept apart: [`Rpc`](Self::Rpc) means the call never
/// reached a protocol answer, [`Status`](Self::Status) means the server
/// answered and refused. Only the second says anything about the export.
#[derive(Debug)]
#[non_exhaustive]
pub enum Nfs3Fault<E> {
    /// Transport or RPC failure -- no protocol answer was received.
    Rpc(E),
    /// The server answered with a non-OK status.
    Status(Nfs3Error),
}

impl<E: std::fmt::Display> std::fmt::Display for Nfs3Fault<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rpc(e) => e.fmt(f),
            Self::Status(s) => s.fmt(f),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for Nfs3Fault<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Rpc(e) => Some(e),
            Self::Status(s) => Some(s),
        }
    }
}

impl<E> Nfs3Fault<E> {
    /// The protocol status, when the server returned one.
    #[must_use]
    pub const fn status(&self) -> Option<Nfs3Error> {
        match self {
            Self::Status(s) => Some(*s),
            Self::Rpc(_) => None,
        }
    }

    /// Whether the server refused on permission grounds.
    ///
    /// Expected rather than exceptional when probing identities: it means the
    /// call was processed and denied, which is a result worth recording.
    #[must_use]
    pub const fn is_permission_denied(&self) -> bool {
        matches!(self, Self::Status(s) if s.is_permission_denied())
    }

    /// Whether the handle named nothing that exists.
    ///
    /// Half of the handle oracle, and also the signal to re-resolve a path: a
    /// handle cached across a server-side rename or remount goes stale.
    #[must_use]
    pub const fn is_stale(&self) -> bool {
        matches!(self, Self::Status(s) if s.is_handle_oracle_hit())
    }

    /// Whether the named entry does not exist.
    #[must_use]
    pub const fn is_not_found(&self) -> bool {
        matches!(self, Self::Status(Nfs3Error::NoEnt))
    }
}

/// Result of a `READ`.
#[derive(Debug, Clone)]
pub struct ReadChunk {
    /// Bytes returned, which may be fewer than requested even mid-file.
    pub data: Vec<u8>,
    /// Whether the server reports end-of-file at this offset.
    pub eof: bool,
    /// Attributes after the read, when the server supplied them.
    pub attrs: Option<FileAttrs>,
}

/// Result of a `WRITE`.
#[derive(Debug, Clone, Copy)]
pub struct WriteAck {
    /// Bytes the server accepted.
    pub count: u32,
    /// How durably the server committed them.
    pub committed: stable_how,
    /// The server's write verifier (RFC 1813 sec. 3.3.7).
    ///
    /// An `UNSTABLE` write is only safe once a later COMMIT returns the same
    /// value; a different one means the server restarted and may have lost
    /// the data, which must then be written again.
    pub verifier: [u8; 8],
}

/// One page of a directory listing.
#[derive(Debug, Clone)]
pub struct DirPage {
    /// Entries in this page.
    pub entries: Vec<DirEntryPlus>,
    /// Whether the directory is exhausted.
    pub eof: bool,
    /// Cursor for the next page.
    pub cookie: u64,
    /// Verifier the server expects echoed back on the next page.
    ///
    /// A server may invalidate a listing between pages; echoing the verifier
    /// is how it tells the client the listing has shifted underneath it.
    pub cookieverf: cookieverf3,
}

/// A result a caller-supplied cap may have cut short.
#[derive(Debug, Clone)]
pub struct Capped<T> {
    /// What was collected; never more than the cap.
    pub value: T,
    /// Whether the server had more to give when the cap was reached.
    pub truncated: bool,
}

/// One page of a READDIR listing: names and file IDs, no attributes.
#[derive(Debug, Clone)]
pub struct NamePage {
    /// Entries in this page.
    pub entries: Vec<DirEntry>,
    /// Whether the directory is exhausted.
    pub eof: bool,
    /// Cursor for the next page.
    pub cookie: u64,
    /// Verifier the server expects echoed back on the next page.
    pub cookieverf: cookieverf3,
}

/// A directory listing in which every entry was given its attributes and its
/// handle where the server would supply them; see
/// [`list_dir_filled`](Nfs3Client::list_dir_filled).
#[derive(Debug, Clone)]
pub struct Listing {
    /// The entries; never more than the cap.
    pub entries: Vec<DirEntryPlus>,
    /// Whether the server had more entries than the cap allowed.
    pub truncated: bool,
    /// Whether the listing was made with READDIR because the server has no
    /// READDIRPLUS.
    pub by_readdir: bool,
    /// What completing the entries took.
    pub fill: FillStats,
}

/// What [`fill_entries`](Nfs3Client::fill_entries) did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FillStats {
    /// Entries that arrived without attributes or without a handle.
    pub bare: usize,
    /// Of those, the ones a LOOKUP completed.
    pub filled: usize,
    /// Of those, the ones whose LOOKUP the server refused; they stay bare.
    pub refused: usize,
    /// Of those, the ones left bare because the caller's limit on LOOKUPs was
    /// reached.
    pub over_limit: usize,
}

/// Convert a wire result into a domain result, flattening both failure shapes.
///
/// `from_nfsstat3` returns `None` only for `NFS3_OK`, which cannot appear in
/// the error arm of a wire result; mapping it to a server fault keeps the
/// conversion total without a panic on a malformed reply.
fn flatten<T, U, E>(res: Result<Nfs3Result<T, U>, E>) -> Result<T, Nfs3Fault<E>> {
    match res {
        Ok(Nfs3Result::Ok(ok)) => Ok(ok),
        Ok(Nfs3Result::Err((status, _))) => Err(Nfs3Fault::Status(Nfs3Error::from_nfsstat3(status).unwrap_or(Nfs3Error::ServerFault))),
        Err(e) => Err(Nfs3Fault::Rpc(e)),
    }
}

/// Borrow a `post_op_attr` as domain attributes, if the server sent any.
fn opt_attrs(a: &post_op_attr) -> Option<FileAttrs> {
    match a {
        Nfs3Option::Some(x) => Some(FileAttrs::from_fattr3(x)),
        Nfs3Option::None => None,
    }
}

/// The handle a creating procedure returned, if the server sent one.
fn opt_handle(fh: &post_op_fh3) -> Option<FileHandle> {
    match fh {
        Nfs3Option::Some(fh) => Some(FileHandle::from_nfs_fh3(fh)),
        Nfs3Option::None => None,
    }
}

/// Build the `diropargs3` every directory-scoped procedure takes.
///
/// The name goes out as the bytes given: `filename3` has no encoding
/// (RFC 1813 sec. 2.5), and a server's names need not be UTF-8.
fn dirop(dir: &FileHandle, name: &[u8]) -> diropargs3<'static> {
    diropargs3 { dir: dir.to_nfs_fh3(), name: filename3(Opaque::owned(name.to_vec())) }
}

/// A name for display: UTF-8 where it is, replacement characters where not.
fn display_name(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw).into_owned()
}

impl<T: RpcTransport> Nfs3Client<T> {
    /// Check that the service responds. Touches no filesystem state.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes.
    pub async fn ping(&self) -> Result<(), Nfs3Fault<T::Error>> {
        self.null().await.map_err(Nfs3Fault::Rpc)
    }

    /// Fetch a file's attributes.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn attrs(&self, fh: &FileHandle) -> Result<FileAttrs, Nfs3Fault<T::Error>> {
        let ok = flatten(self.getattr(&GETATTR3args { object: fh.to_nfs_fh3() }).await)?;
        Ok(FileAttrs::from_fattr3(&ok.obj_attributes))
    }

    /// Apply new attributes. Returns the object's attributes after the
    /// change, when the server sent them.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn set_attrs(&self, fh: &FileHandle, attrs: sattr3) -> Result<Option<FileAttrs>, Nfs3Fault<T::Error>> {
        let ok = flatten(self.setattr(&SETATTR3args { object: fh.to_nfs_fh3(), new_attributes: attrs, guard: Nfs3Option::None }).await)?;
        Ok(opt_attrs(&ok.obj_wcc.after))
    }

    /// Apply new attributes only if the object's ctime is still `ctime`.
    ///
    /// The guard of RFC 1813 sec. 3.3.2: the server compares `ctime` with
    /// the object's own and answers `NFS3ERR_NOT_SYNC` when they differ, so
    /// a change made since the caller last read the attributes is not
    /// overwritten blindly. Returns the attributes after the change, when the
    /// server sent them.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn set_attrs_guarded(&self, fh: &FileHandle, attrs: sattr3, ctime: NfsTime) -> Result<Option<FileAttrs>, Nfs3Fault<T::Error>> {
        let ok = flatten(self.setattr(&SETATTR3args { object: fh.to_nfs_fh3(), new_attributes: attrs, guard: Nfs3Option::Some(ctime.into()) }).await)?;
        Ok(opt_attrs(&ok.obj_wcc.after))
    }

    /// Resolve one path component within a directory.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn resolve(&self, dir: &FileHandle, name: &(impl AsRef<[u8]> + ?Sized)) -> Result<(FileHandle, Option<FileAttrs>), Nfs3Fault<T::Error>> {
        let ok = flatten(self.lookup(&LOOKUP3args { what: dirop(dir, name.as_ref()) }).await)?;
        Ok((FileHandle::from_nfs_fh3(&ok.object), opt_attrs(&ok.obj_attributes)))
    }

    /// Ask which of `mask`'s operations the server believes it would permit.
    ///
    /// Advisory only (RFC 1813 sec. 3.3.4): the server may allow an operation
    /// here and refuse it for real, or the reverse. Confirm by attempting it.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn check_access(&self, fh: &FileHandle, mask: u32) -> Result<u32, Nfs3Fault<T::Error>> {
        let ok = flatten(self.access(&ACCESS3args { object: fh.to_nfs_fh3(), access: mask }).await)?;
        Ok(ok.access)
    }

    /// Read a symbolic link's target, for display.
    ///
    /// A target that is not UTF-8 has its invalid bytes replaced; use
    /// [`read_link_raw`](Self::read_link_raw) to get it as sent.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn read_link(&self, fh: &FileHandle) -> Result<String, Nfs3Fault<T::Error>> {
        Ok(display_name(&self.read_link_raw(fh).await?))
    }

    /// Read a symbolic link's target as the bytes the server sent.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn read_link_raw(&self, fh: &FileHandle) -> Result<Vec<u8>, Nfs3Fault<T::Error>> {
        let ok = flatten(self.readlink(&READLINK3args { symlink: fh.to_nfs_fh3() }).await)?;
        Ok(ok.data.0.into_owned())
    }

    /// Read up to `count` bytes at `offset`.
    ///
    /// A short read mid-file is legal and does not mean end-of-file; use
    /// [`eof`](ReadChunk::eof), or [`read_all`](Self::read_all) to loop.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn read_at(&self, fh: &FileHandle, offset: u64, count: u32) -> Result<ReadChunk, Nfs3Fault<T::Error>> {
        let ok = flatten(self.read(&READ3args { file: fh.to_nfs_fh3(), offset, count }).await)?;
        Ok(ReadChunk { data: ok.data.0.into_owned(), eof: ok.eof, attrs: opt_attrs(&ok.file_attributes) })
    }

    /// Write `data` at `offset`.
    ///
    /// `stable` takes either the wire `stable_how` or a [`WriteStable`](super::WriteStable).
    /// The server may accept fewer bytes than given (RFC 1813 sec. 3.3.7):
    /// [`count`](WriteAck::count) says how many, and the rest is the caller's
    /// to send again.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn write_at(&self, fh: &FileHandle, offset: u64, data: &[u8], stable: impl Into<stable_how>) -> Result<WriteAck, Nfs3Fault<T::Error>> {
        let count = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let ok = flatten(self.write(&WRITE3args { file: fh.to_nfs_fh3(), offset, count, stable: stable.into(), data: Opaque::borrowed(data) }).await)?;
        Ok(WriteAck { count: ok.count, committed: ok.committed, verifier: ok.verf.0 })
    }

    /// Create a regular file, `UNCHECKED`: an existing file of that name is
    /// not an error.
    ///
    /// RFC 1813 sec. 3.3.8 does not say what `attrs` do to a file that
    /// already exists. Servers in the BSD and Linux tradition apply the size
    /// and nothing else, so a size of 0 truncates it.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn create_file(&self, dir: &FileHandle, name: &(impl AsRef<[u8]> + ?Sized), attrs: sattr3) -> Result<Option<FileHandle>, Nfs3Fault<T::Error>> {
        self.create_how(dir, name.as_ref(), createhow3::UNCHECKED(attrs)).await
    }

    /// Create a regular file, `GUARDED`: fails with `NFS3ERR_EXIST` if the
    /// name is taken.
    ///
    /// Not exactly-once (RFC 1813 sec. 3.3.8): if the reply is lost and the
    /// request is sent again, the second can fail with `NFS3ERR_EXIST` though
    /// the first created the file. [`create_file_exclusive`](Self::create_file_exclusive)
    /// closes that gap.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn create_file_guarded(&self, dir: &FileHandle, name: &(impl AsRef<[u8]> + ?Sized), attrs: sattr3) -> Result<Option<FileHandle>, Nfs3Fault<T::Error>> {
        self.create_how(dir, name.as_ref(), createhow3::GUARDED(attrs)).await
    }

    /// Create a regular file, `EXCLUSIVE`: fails with `NFS3ERR_EXIST` unless
    /// the existing file was created with this same `verifier`.
    ///
    /// The server stores the verifier with the file, so sending the request
    /// again with the same one succeeds, and anyone else's create fails
    /// (RFC 1813 sec. 3.3.8). No attributes can be given, since the server may
    /// keep the verifier in the file's own metadata: follow a successful
    /// create with [`set_attrs`](Self::set_attrs) and trust no attribute
    /// before that. A server that cannot keep the verifier answers
    /// `NFS3ERR_NOTSUPP`.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn create_file_exclusive(&self, dir: &FileHandle, name: &(impl AsRef<[u8]> + ?Sized), verifier: [u8; 8]) -> Result<Option<FileHandle>, Nfs3Fault<T::Error>> {
        self.create_how(dir, name.as_ref(), createhow3::EXCLUSIVE(createverf3(verifier))).await
    }

    /// CREATE in whichever mode `how` names.
    async fn create_how(&self, dir: &FileHandle, name: &[u8], how: createhow3) -> Result<Option<FileHandle>, Nfs3Fault<T::Error>> {
        let ok = flatten(self.create(&CREATE3args { where_: dirop(dir, name), how }).await)?;
        Ok(opt_handle(&ok.obj))
    }

    /// Create a directory.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn create_dir(&self, dir: &FileHandle, name: &(impl AsRef<[u8]> + ?Sized), attrs: sattr3) -> Result<Option<FileHandle>, Nfs3Fault<T::Error>> {
        let ok = flatten(self.mkdir(&MKDIR3args { where_: dirop(dir, name.as_ref()), attributes: attrs }).await)?;
        Ok(opt_handle(&ok.obj))
    }

    /// Create a symbolic link pointing at `target`.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn create_symlink(&self, dir: &FileHandle, name: &(impl AsRef<[u8]> + ?Sized), target: &(impl AsRef<[u8]> + ?Sized), attrs: sattr3) -> Result<(), Nfs3Fault<T::Error>> {
        let data = symlinkdata3 { symlink_attributes: attrs, symlink_data: nfspath3(Opaque::owned(target.as_ref().to_vec())) };
        drop(flatten(self.symlink(&SYMLINK3args { where_: dirop(dir, name.as_ref()), symlink: data }).await)?);
        Ok(())
    }

    /// Create a device node, socket or named pipe.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status: `NFS3ERR_BADTYPE` when it does not create
    /// that type.
    pub async fn make_node(&self, dir: &FileHandle, name: &(impl AsRef<[u8]> + ?Sized), kind: SpecialFile, attrs: sattr3) -> Result<Option<FileHandle>, Nfs3Fault<T::Error>> {
        let device = |major, minor| devicedata3 { dev_attributes: attrs, spec: specdata3 { specdata1: major, specdata2: minor } };
        let what = match kind {
            SpecialFile::Character { major, minor } => mknoddata3::NF3CHR(device(major, minor)),
            SpecialFile::Block { major, minor } => mknoddata3::NF3BLK(device(major, minor)),
            SpecialFile::Socket => mknoddata3::NF3SOCK(attrs),
            SpecialFile::Fifo => mknoddata3::NF3FIFO(attrs),
        };
        let ok = flatten(self.mknod(&MKNOD3args { where_: dirop(dir, name.as_ref()), what }).await)?;
        Ok(opt_handle(&ok.obj))
    }

    /// Remove a non-directory entry.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn unlink(&self, dir: &FileHandle, name: &(impl AsRef<[u8]> + ?Sized)) -> Result<(), Nfs3Fault<T::Error>> {
        let _ = flatten(self.remove(&REMOVE3args { object: dirop(dir, name.as_ref()) }).await)?;
        Ok(())
    }

    /// Remove a directory.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn remove_dir(&self, dir: &FileHandle, name: &(impl AsRef<[u8]> + ?Sized)) -> Result<(), Nfs3Fault<T::Error>> {
        let _ = flatten(self.rmdir(&RMDIR3args { object: dirop(dir, name.as_ref()) }).await)?;
        Ok(())
    }

    /// Rename an entry, possibly across directories.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn rename_entry(&self, from_dir: &FileHandle, from: &(impl AsRef<[u8]> + ?Sized), to_dir: &FileHandle, to: &(impl AsRef<[u8]> + ?Sized)) -> Result<(), Nfs3Fault<T::Error>> {
        let _ = flatten(self.rename(&RENAME3args { from: dirop(from_dir, from.as_ref()), to: dirop(to_dir, to.as_ref()) }).await)?;
        Ok(())
    }

    /// Create a hard link to an existing object.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn hard_link(&self, fh: &FileHandle, dir: &FileHandle, name: &(impl AsRef<[u8]> + ?Sized)) -> Result<(), Nfs3Fault<T::Error>> {
        let _ = flatten(self.link(&LINK3args { file: fh.to_nfs_fh3(), link: dirop(dir, name.as_ref()) }).await)?;
        Ok(())
    }

    /// Flush unstable writes in a range to stable storage and return the
    /// server's write verifier.
    ///
    /// A `count` of 0 flushes from `offset` to the end of the file
    /// (RFC 1813 sec. 3.3.21). The data is only safe if the verifier equals
    /// the one every `UNSTABLE` WRITE returned: a different one means the
    /// server restarted in between and may have lost what it had not yet
    /// written out, which must then be written again.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn commit_range(&self, fh: &FileHandle, offset: u64, count: u32) -> Result<[u8; 8], Nfs3Fault<T::Error>> {
        let ok = flatten(self.commit(&COMMIT3args { file: fh.to_nfs_fh3(), offset, count }).await)?;
        Ok(ok.verf.0)
    }

    /// Flush the whole file to stable storage and return the server's write
    /// verifier.
    ///
    /// [`commit_range`](Self::commit_range) from offset 0 with count 0. The
    /// verifier is also a restart oracle: it is constant for one instance of
    /// the server, so a change between two probes means the server restarted
    /// (or discarded its volatile cache).
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn commit_verifier(&self, fh: &FileHandle) -> Result<[u8; 8], Nfs3Fault<T::Error>> {
        self.commit_range(fh, 0, 0).await
    }

    /// Dynamic filesystem statistics.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn stat_fs(&self, fh: &FileHandle) -> Result<super::FsStat, Nfs3Fault<T::Error>> {
        let ok = flatten(self.fsstat(&FSSTAT3args { fsroot: fh.to_nfs_fh3() }).await)?;
        Ok(super::FsStat { total_bytes: ok.tbytes, free_bytes: ok.fbytes, avail_bytes: ok.abytes, total_files: ok.tfiles, free_files: ok.ffiles, avail_files: ok.afiles, invarsec: ok.invarsec })
    }

    /// Static filesystem limits and capabilities.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn info_fs(&self, fh: &FileHandle) -> Result<super::FsInfo, Nfs3Fault<T::Error>> {
        let ok = flatten(self.fsinfo(&FSINFO3args { fsroot: fh.to_nfs_fh3() }).await)?;
        Ok(super::FsInfo { rtmax: ok.rtmax, rtpref: ok.rtpref, rtmult: ok.rtmult, wtmax: ok.wtmax, wtpref: ok.wtpref, wtmult: ok.wtmult, dtpref: ok.dtpref, max_file_size: ok.maxfilesize, time_delta: ok.time_delta.into(), properties: ok.properties })
    }

    /// POSIX pathname limits and filename behaviour for a filesystem object.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn path_conf(&self, fh: &FileHandle) -> Result<PathConf, Nfs3Fault<T::Error>> {
        let ok = flatten(self.pathconf(&PATHCONF3args { object: fh.to_nfs_fh3() }).await)?;
        Ok(PathConf { linkmax: ok.linkmax, name_max: ok.name_max, no_trunc: ok.no_trunc, chown_restricted: ok.chown_restricted, case_insensitive: ok.case_insensitive, case_preserving: ok.case_preserving })
    }

    /// Read one page of a directory with READDIRPLUS: names, attributes and
    /// handles.
    ///
    /// Start with a `cookie` of 0 and a zero `cookieverf`; for each later
    /// page pass back the cookie and verifier of the page before
    /// (RFC 1813 sec. 3.3.17).
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status: `NFS3ERR_NOTSUPP` from a server without
    /// READDIRPLUS, `NFS3ERR_BAD_COOKIE` when the directory changed under the cookie.
    pub async fn list_dir_page(&self, dir: &FileHandle, cookie: u64, cookieverf: cookieverf3) -> Result<DirPage, Nfs3Fault<T::Error>> {
        // `dircount` bounds the names alone and `maxcount` the whole reply.
        // An eighth is what the Linux client asks for, and leaves room for
        // the attributes and handle that come with each name.
        let maxcount = self.dir_page_size();
        let args = READDIRPLUS3args { dir: dir.to_nfs_fh3(), cookie, cookieverf, dircount: maxcount / DIRCOUNT_SHARE, maxcount };
        let ok = flatten(self.readdirplus(&args).await)?;
        let mut entries = Vec::new();
        let mut last_cookie = cookie;
        for e in ok.reply.entries.0 {
            last_cookie = e.cookie;
            let raw_name = e.name.0.into_owned();
            entries.push(DirEntryPlus { fileid: e.fileid, name: display_name(&raw_name), raw_name, cookie: e.cookie, attrs: opt_attrs(&e.name_attributes), handle: opt_handle(&e.name_handle) });
        }
        Ok(DirPage { entries, eof: ok.reply.eof, cookie: last_cookie, cookieverf: ok.cookieverf })
    }

    /// Read one page of a directory with READDIR: names and file IDs only.
    ///
    /// What a server without READDIRPLUS still answers. Paging works as for
    /// [`list_dir_page`](Self::list_dir_page) (RFC 1813 sec. 3.3.16).
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn list_names_page(&self, dir: &FileHandle, cookie: u64, cookieverf: cookieverf3) -> Result<NamePage, Nfs3Fault<T::Error>> {
        let args = READDIR3args { dir: dir.to_nfs_fh3(), cookie, cookieverf, count: self.dir_page_size() };
        let ok = flatten(self.readdir(&args).await)?;
        let mut entries = Vec::new();
        let mut last_cookie = cookie;
        for e in ok.reply.entries.0 {
            last_cookie = e.cookie;
            let raw_name = e.name.0.into_owned();
            entries.push(DirEntry { fileid: e.fileid, name: display_name(&raw_name), raw_name, cookie: e.cookie });
        }
        Ok(NamePage { entries, eof: ok.reply.eof, cookie: last_cookie, cookieverf: ok.cookieverf })
    }

    /// One page of a listing, by READDIRPLUS or by READDIR.
    ///
    /// A READDIR entry becomes a [`DirEntryPlus`] with neither attributes nor
    /// a handle, which is also what READDIRPLUS may return for an entry.
    async fn dir_page(&self, dir: &FileHandle, cookie: u64, cookieverf: cookieverf3, plus: bool) -> Result<DirPage, Nfs3Fault<T::Error>> {
        if plus {
            return self.list_dir_page(dir, cookie, cookieverf).await;
        }
        let page = self.list_names_page(dir, cookie, cookieverf).await?;
        let entries = page.entries.into_iter().map(|e| DirEntryPlus { fileid: e.fileid, name: e.name, raw_name: e.raw_name, cookie: e.cookie, attrs: None, handle: None }).collect();
        Ok(DirPage { entries, eof: page.eof, cookie: page.cookie, cookieverf: page.cookieverf })
    }

    /// Read a directory to completion, paging as needed.
    ///
    /// `max_entries` bounds the result: the server chooses both the page size
    /// and the end-of-file flag, so an unbounded loop is at its mercy. A
    /// listing cut at the cap is returned without saying so; use
    /// [`list_dir_capped`](Self::list_dir_capped) to find out.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn list_dir(&self, dir: &FileHandle, max_entries: usize) -> Result<Vec<DirEntryPlus>, Nfs3Fault<T::Error>> {
        Ok(self.list_dir_capped(dir, max_entries).await?.value)
    }

    /// [`list_dir`](Self::list_dir), also reporting whether the cap cut the
    /// listing short.
    ///
    /// Lists with READDIRPLUS. A server that answers it with
    /// `NFS3ERR_NOTSUPP` (RFC 1813 sec. 3.3.17 lists that error for
    /// READDIRPLUS and not for READDIR) is listed with READDIR instead, whose
    /// entries carry no attributes and no handle. When the directory changes
    /// between pages and the server rejects the cookie with
    /// `NFS3ERR_BAD_COOKIE` (sec. 3.3.16), the listing starts over once from
    /// the beginning; a second rejection is returned as the error.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn list_dir_capped(&self, dir: &FileHandle, max_entries: usize) -> Result<Capped<Vec<DirEntryPlus>>, Nfs3Fault<T::Error>> {
        Ok(self.list_dir_inner(dir, max_entries).await?.0)
    }

    /// [`list_dir_capped`](Self::list_dir_capped), and whether READDIR had to
    /// stand in for READDIRPLUS.
    async fn list_dir_inner(&self, dir: &FileHandle, max_entries: usize) -> Result<(Capped<Vec<DirEntryPlus>>, bool), Nfs3Fault<T::Error>> {
        let mut plus = true;
        let mut restarted = false;
        let mut out = Vec::new();
        let mut cookie = 0_u64;
        let mut verf = cookieverf3::default();
        loop {
            let page = match self.dir_page(dir, cookie, verf, plus).await {
                Ok(page) => page,
                Err(Nfs3Fault::Status(Nfs3Error::NotSupp)) if plus => {
                    plus = false;
                    out.clear();
                    cookie = 0;
                    verf = cookieverf3::default();
                    continue;
                },
                // A first page has no cookie to go stale, so only a later one
                // is worth starting over for.
                Err(Nfs3Fault::Status(Nfs3Error::BadCookie)) if cookie != 0 && !restarted => {
                    restarted = true;
                    out.clear();
                    cookie = 0;
                    verf = cookieverf3::default();
                    continue;
                },
                Err(e) => return Err(e),
            };
            let done = page.eof || page.entries.is_empty();
            // Echo the server's verifier so it can tell us the listing shifted.
            verf = page.cookieverf;
            cookie = page.cookie;
            out.extend(page.entries);
            if done || out.len() >= max_entries {
                // Entries were dropped, or the server had pages left to send.
                let truncated = out.len() > max_entries || !done;
                out.truncate(max_entries);
                return Ok((Capped { value: out, truncated }, !plus));
            }
        }
    }

    /// Complete the entries of a listing that came without attributes or
    /// without a handle, with one LOOKUP each.
    ///
    /// READDIR gives neither, and READDIRPLUS may leave either out of any
    /// entry (`post_op_attr` and `post_op_fh3`, RFC 1813 sec. 3.3.17). Servers
    /// do: the Linux server sends an entry that is a mount point bare, and a
    /// LOOKUP of that name answers with the root of the file system mounted
    /// there. `..` is left alone: it may name a directory outside what was
    /// listed. `.` is `dir` itself, so it gets `dir` as its handle and one
    /// GETATTR for its attributes, outside the count and the limit.
    ///
    /// At most `max_lookups` LOOKUPs are sent, with a GETATTR after one whose
    /// reply carried no attributes. An entry the server refuses to look up
    /// stays bare and is counted; so is one past the limit.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when a call gets no reply that decodes. A status is not an error
    /// here: the entry it was for stays as it was.
    pub async fn fill_entries(&self, dir: &FileHandle, entries: &mut [DirEntryPlus], max_lookups: usize) -> Result<FillStats, Nfs3Fault<T::Error>> {
        let mut stats = FillStats::default();
        for entry in entries.iter_mut() {
            if (entry.attrs.is_some() && entry.handle.is_some()) || entry.raw_name == b".." {
                continue;
            }
            if entry.raw_name == b"." {
                match self.attrs(dir).await {
                    Ok(attrs) => entry.attrs = Some(attrs),
                    Err(Nfs3Fault::Status(_)) => {},
                    Err(e) => return Err(e),
                }
                entry.handle = Some(dir.clone());
                continue;
            }
            stats.bare += 1;
            if stats.filled + stats.refused >= max_lookups {
                stats.over_limit += 1;
                continue;
            }
            let (fh, attrs) = match self.resolve(dir, &entry.raw_name).await {
                Ok(found) => found,
                Err(Nfs3Fault::Status(_)) => {
                    stats.refused += 1;
                    continue;
                },
                Err(e) => return Err(e),
            };
            // What LOOKUP says replaces what the listing said: for a mount
            // point the two describe different objects, and the handle
            // belongs to LOOKUP's.
            let attrs = match attrs {
                Some(attrs) => Some(attrs),
                None => match self.attrs(&fh).await {
                    Ok(attrs) => Some(attrs),
                    Err(Nfs3Fault::Status(_)) => entry.attrs,
                    Err(e) => return Err(e),
                },
            };
            entry.attrs = attrs;
            entry.handle = Some(fh);
            stats.filled += 1;
        }
        Ok(stats)
    }

    /// List a directory so that every entry has its attributes and its
    /// handle: [`list_dir_capped`](Self::list_dir_capped), then
    /// [`fill_entries`](Self::fill_entries).
    ///
    /// `max_entries` bounds the listing and `max_lookups` the LOOKUPs spent
    /// on completing it. On a server without READDIRPLUS every entry needs
    /// one.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when a call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server refuses the listing itself.
    pub async fn list_dir_filled(&self, dir: &FileHandle, max_entries: usize, max_lookups: usize) -> Result<Listing, Nfs3Fault<T::Error>> {
        let (listed, by_readdir) = self.list_dir_inner(dir, max_entries).await?;
        let mut entries = listed.value;
        let fill = self.fill_entries(dir, &mut entries, max_lookups).await?;
        Ok(Listing { entries, truncated: listed.truncated, by_readdir, fill })
    }

    /// Read a whole file, up to `max_bytes`.
    ///
    /// The server controls both the reported size and whether each chunk is
    /// non-empty, so neither can be the sole loop bound -- `max_bytes` is a
    /// hard cap so a hostile server cannot drive an unbounded allocation. A
    /// file cut at the cap is returned without saying so; use
    /// [`read_all_capped`](Self::read_all_capped) to find out.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn read_all(&self, fh: &FileHandle, max_bytes: usize) -> Result<Vec<u8>, Nfs3Fault<T::Error>> {
        Ok(self.read_all_capped(fh, max_bytes).await?.value)
    }

    /// [`read_all`](Self::read_all), also reporting whether the cap cut the
    /// file short.
    ///
    /// When the data reaches the cap exactly without the server signalling
    /// end-of-file, one more single-byte READ settles whether anything follows.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn read_all_capped(&self, fh: &FileHandle, max_bytes: usize) -> Result<Capped<Vec<u8>>, Nfs3Fault<T::Error>> {
        let mut out = Vec::new();
        let mut offset = 0_u64;
        loop {
            let want = u32::try_from(max_bytes.saturating_sub(out.len()).min(READ_CHUNK)).unwrap_or(u32::MAX);
            if want == 0 {
                // At the cap with no end-of-file seen yet: probe past it.
                let truncated = !self.read_at(fh, offset, 1).await?.data.is_empty();
                return Ok(Capped { value: out, truncated });
            }
            let chunk = self.read_at(fh, offset, want).await?;
            let got = chunk.data.len();
            out.extend_from_slice(&chunk.data);
            // A zero-length reply with eof unset would otherwise spin forever.
            if chunk.eof || got == 0 {
                let truncated = out.len() > max_bytes;
                out.truncate(max_bytes);
                return Ok(Capped { value: out, truncated });
            }
            if out.len() > max_bytes {
                out.truncate(max_bytes);
                return Ok(Capped { value: out, truncated: true });
            }
            offset = offset.saturating_add(got as u64);
        }
    }

    /// Walk a slash-separated path from `root`.
    ///
    /// Empty components are skipped, so a leading or doubled slash is harmless.
    /// Every other component, `.` and `..` included, is sent to the server as
    /// it is (RFC 1813 sec. 3.2), and symbolic links are not followed
    /// (sec. 3.3.3).
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn walk(&self, root: &FileHandle, path: &(impl AsRef<[u8]> + ?Sized)) -> Result<(FileHandle, Option<FileAttrs>), Nfs3Fault<T::Error>> {
        let mut fh = root.clone();
        let mut attrs = None;
        for component in path.as_ref().split(|&b| b == b'/').filter(|c| !c.is_empty()) {
            let (next, a) = self.resolve(&fh, component).await?;
            fh = next;
            attrs = a;
        }
        Ok((fh, attrs))
    }

    /// Whether a handle names a directory.
    ///
    /// # Errors
    ///
    /// Returns `Nfs3Fault::Rpc` when the call gets no reply that decodes, and `Nfs3Fault::Status`
    /// when the server answers with a non-OK status.
    pub async fn is_dir(&self, fh: &FileHandle) -> Result<bool, Nfs3Fault<T::Error>> {
        Ok(self.attrs(fh).await?.file_type == FileType::Directory)
    }
}

/// The part of a READDIRPLUS page asked for as names: `dircount` is
/// `maxcount` divided by this.
const DIRCOUNT_SHARE: u32 = 8;

/// Bytes requested per `READ` in [`Nfs3Client::read_all`].
///
/// 64 KiB is the usual `rtpref` on Linux servers; a server answers a larger
/// request with a short read anyway, so asking for more buys nothing.
const READ_CHUNK: usize = 64 * 1024;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::nfsstat3;

    /// A fault carrying a permission denial must be distinguishable from a
    /// transport failure -- the whole point of keeping the two variants apart.
    #[test]
    fn permission_denial_is_not_a_transport_failure() {
        let denied: Nfs3Fault<std::io::Error> = Nfs3Fault::Status(Nfs3Error::Acces);
        assert!(denied.is_permission_denied());
        assert_eq!(denied.status(), Some(Nfs3Error::Acces));

        let dead: Nfs3Fault<std::io::Error> = Nfs3Fault::Rpc(std::io::Error::from(std::io::ErrorKind::ConnectionReset));
        assert!(!dead.is_permission_denied());
        assert_eq!(dead.status(), None, "a transport failure says nothing about permissions");
    }

    #[test]
    fn stale_is_reported_for_handle_reresolution() {
        let stale: Nfs3Fault<std::io::Error> = Nfs3Fault::Status(Nfs3Error::Stale);
        assert!(stale.is_stale());
        assert!(!stale.is_not_found(), "STALE and NOENT drive different recovery");
    }

    #[test]
    fn flatten_maps_both_failure_shapes() {
        let ok: Result<Nfs3Result<u32, ()>, std::io::Error> = Ok(Nfs3Result::Ok(7));
        assert_eq!(flatten(ok).ok(), Some(7));

        let denied: Result<Nfs3Result<u32, ()>, std::io::Error> = Ok(Nfs3Result::Err((nfsstat3::NFS3ERR_ACCES, ())));
        assert!(flatten(denied).unwrap_err().is_permission_denied());

        let dead: Result<Nfs3Result<u32, ()>, std::io::Error> = Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset));
        assert_eq!(flatten(dead).unwrap_err().status(), None);
    }
}
