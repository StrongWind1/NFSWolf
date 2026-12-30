//! NFSv3 procedure calls -- [RFC 1813] sec. 3.3.
//!
//! One method per procedure, each a thin wrapper that names the right
//! procedure number and lets the caller supply the already-built argument
//! struct.  Deliberately no retry, caching, or handle management: those are
//! policy decisions the caller owns.
//!
//! One protocol fact is passed down to the transport, which may have such a
//! policy: `NFS3ERR_JUKEBOX` asks for the request to be sent again later
//! (RFC 1813 sec. 2.6). The procedures whose request can be sent twice
//! without changing its outcome go out through
//! [`RpcTransport::call_checked`] with that status named as the reply to
//! repeat on. The others do not: MKDIR, SYMLINK, MKNOD, REMOVE, RMDIR, RENAME,
//! LINK, a GUARDED CREATE and a guarded SETATTR report a different result the
//! second time if the first attempt took effect after all (`NFS3ERR_EXIST`,
//! `NFS3ERR_NOENT`, `NFS3ERR_NOT_SYNC`), so their JUKEBOX is the caller's to
//! see. A transport without a retry policy sends every call once.
//!
//! [RFC 1813]: https://www.rfc-editor.org/rfc/rfc1813

use crate::wire::{
    ACCESS3args, ACCESS3res, COMMIT3args, COMMIT3res, CREATE3args, CREATE3res, FSINFO3args, FSINFO3res, FSSTAT3args, FSSTAT3res, GETATTR3args, GETATTR3res, LINK3args, LINK3res, LOOKUP3args, LOOKUP3res, MKDIR3args, MKDIR3res, MKNOD3args, MKNOD3res, NFS_PROGRAM, PATHCONF3args, PATHCONF3res, PROGRAM,
    READ3args, READ3res, READDIR3args, READDIR3res, READDIRPLUS3args, READDIRPLUS3res, READLINK3args, READLINK3res, REMOVE3args, REMOVE3res, RENAME3args, RENAME3res, RMDIR3args, RMDIR3res, SETATTR3args, SETATTR3res, SYMLINK3args, SYMLINK3res, VERSION, WRITE3args, WRITE3res,
};
use crate::wire::{Nfs3Option, Nfs3Result, createhow3, nfsstat3};
use onc_xdr::{Pack, Unpack, Void};

use onc_rpc_client::RpcTransport;

/// Client for the `NFSv3` service (program 100003, version 3).
///
/// Generic over the transport, so the same client works over a single socket
/// with no policy at all ([`DirectTransport`](onc_rpc_client::DirectTransport)) or
/// over a caller's own pooled, rate-limited implementation.
#[derive(Debug)]
pub struct Nfs3Client<T> {
    transport: T,
    /// Bytes of reply asked for per page of a directory listing.
    dir_page_size: u32,
}

/// Bytes of reply asked for per page of a directory listing unless
/// [`Nfs3Client::with_dir_page_size`] says otherwise.
pub const DEFAULT_DIR_PAGE: u32 = 65_536;

impl<T: RpcTransport> Nfs3Client<T> {
    /// Wrap a transport.
    pub const fn new(transport: T) -> Self {
        Self { transport, dir_page_size: DEFAULT_DIR_PAGE }
    }

    /// The same client asking for up to `bytes` of reply per page of a
    /// directory listing (`maxcount` of READDIRPLUS and `count` of READDIR,
    /// RFC 1813 sec. 3.3.17 and 3.3.16).
    ///
    /// A page is one round trip, so a long directory is listed faster in
    /// large pages. FSINFO's `dtpref` is the size the server prefers; a
    /// server returns less than is asked for whenever it likes.
    #[must_use]
    pub const fn with_dir_page_size(mut self, bytes: u32) -> Self {
        self.dir_page_size = bytes;
        self
    }

    /// Bytes of reply asked for per page of a directory listing.
    pub const fn dir_page_size(&self) -> u32 {
        self.dir_page_size
    }

    /// Borrow the underlying transport.
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    /// Consume the client and return the transport.
    pub fn into_transport(self) -> T {
        self.transport
    }

    /// `NULL` -- do nothing (RFC 1813 sec. 3.3.0).
    ///
    /// Costs the server nothing and touches no filesystem state, which makes
    /// it the standard liveness probe for an RPC service.
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that decodes.
    pub async fn null(&self) -> Result<(), T::Error> {
        let _ = self.call::<Void, Void>(NFS_PROGRAM::NFSPROC3_NULL, &Void).await?;
        Ok(())
    }

    /// `GETATTR` -- retrieve file attributes (RFC 1813 sec. 3.3.1).
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that decodes. A non-OK NFS status
    /// is not an error here: it arrives inside the `Ok` reply.
    pub async fn getattr(&self, args: &GETATTR3args) -> Result<GETATTR3res, T::Error> {
        self.call_resendable(NFS_PROGRAM::NFSPROC3_GETATTR, args).await
    }

    /// `SETATTR` -- set file attributes (RFC 1813 sec. 3.3.2).
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that decodes. A non-OK NFS status
    /// is not an error here: it arrives inside the `Ok` reply.
    pub async fn setattr(&self, args: &SETATTR3args) -> Result<SETATTR3res, T::Error> {
        // Guarded, a second attempt would be refused with NFS3ERR_NOT_SYNC if
        // the first had moved the ctime it is guarded by.
        match args.guard {
            Nfs3Option::None => self.call_resendable(NFS_PROGRAM::NFSPROC3_SETATTR, args).await,
            _ => self.call::<SETATTR3args, SETATTR3res>(NFS_PROGRAM::NFSPROC3_SETATTR, args).await,
        }
    }

    /// `LOOKUP` -- resolve one path component to a file handle
    /// (RFC 1813 sec. 3.3.3).
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that decodes. A non-OK NFS status
    /// is not an error here: it arrives inside the `Ok` reply.
    pub async fn lookup(&self, args: &LOOKUP3args<'_>) -> Result<LOOKUP3res, T::Error> {
        self.call_resendable(NFS_PROGRAM::NFSPROC3_LOOKUP, args).await
    }

    /// `ACCESS` -- ask which operations the caller may perform
    /// (RFC 1813 sec. 3.3.4).
    ///
    /// The answer is advisory.  The server may permit an operation here and
    /// still refuse it, or vice versa, so a positive result must be confirmed
    /// by attempting the real operation.
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that decodes. A non-OK NFS status
    /// is not an error here: it arrives inside the `Ok` reply.
    pub async fn access(&self, args: &ACCESS3args) -> Result<ACCESS3res, T::Error> {
        self.call_resendable(NFS_PROGRAM::NFSPROC3_ACCESS, args).await
    }

    /// `READLINK` -- read a symbolic link's target (RFC 1813 sec. 3.3.5).
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that decodes. A non-OK NFS status
    /// is not an error here: it arrives inside the `Ok` reply.
    pub async fn readlink(&self, args: &READLINK3args) -> Result<READLINK3res<'static>, T::Error> {
        self.call_resendable(NFS_PROGRAM::NFSPROC3_READLINK, args).await
    }

    /// `READ` -- read from a file (RFC 1813 sec. 3.3.6).
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that decodes. A non-OK NFS status
    /// is not an error here: it arrives inside the `Ok` reply.
    pub async fn read(&self, args: &READ3args) -> Result<READ3res<'static>, T::Error> {
        self.call_resendable(NFS_PROGRAM::NFSPROC3_READ, args).await
    }

    /// `WRITE` -- write to a file (RFC 1813 sec. 3.3.7).
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that decodes. A non-OK NFS status
    /// is not an error here: it arrives inside the `Ok` reply.
    pub async fn write(&self, args: &WRITE3args<'_>) -> Result<WRITE3res, T::Error> {
        self.call_resendable(NFS_PROGRAM::NFSPROC3_WRITE, args).await
    }

    /// `CREATE` -- create a regular file (RFC 1813 sec. 3.3.8).
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that decodes. A non-OK NFS status
    /// is not an error here: it arrives inside the `Ok` reply.
    pub async fn create(&self, args: &CREATE3args<'_>) -> Result<CREATE3res, T::Error> {
        // UNCHECKED accepts a file that is already there, and EXCLUSIVE one
        // made with the same verifier; GUARDED would answer NFS3ERR_EXIST to
        // its own earlier attempt.
        match args.how {
            createhow3::GUARDED(_) => self.call::<CREATE3args<'_>, CREATE3res>(NFS_PROGRAM::NFSPROC3_CREATE, args).await,
            _ => self.call_resendable(NFS_PROGRAM::NFSPROC3_CREATE, args).await,
        }
    }

    /// `MKDIR` -- create a directory (RFC 1813 sec. 3.3.9).
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that decodes. A non-OK NFS status
    /// is not an error here: it arrives inside the `Ok` reply.
    pub async fn mkdir(&self, args: &MKDIR3args<'_>) -> Result<MKDIR3res, T::Error> {
        self.call::<MKDIR3args<'_>, MKDIR3res>(NFS_PROGRAM::NFSPROC3_MKDIR, args).await
    }

    /// `SYMLINK` -- create a symbolic link (RFC 1813 sec. 3.3.10).
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that decodes. A non-OK NFS status
    /// is not an error here: it arrives inside the `Ok` reply.
    pub async fn symlink(&self, args: &SYMLINK3args<'_>) -> Result<SYMLINK3res, T::Error> {
        self.call::<SYMLINK3args<'_>, SYMLINK3res>(NFS_PROGRAM::NFSPROC3_SYMLINK, args).await
    }

    /// `MKNOD` -- create a device, socket, or FIFO (RFC 1813 sec. 3.3.11).
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that decodes. A non-OK NFS status
    /// is not an error here: it arrives inside the `Ok` reply.
    pub async fn mknod(&self, args: &MKNOD3args<'_>) -> Result<MKNOD3res, T::Error> {
        self.call::<MKNOD3args<'_>, MKNOD3res>(NFS_PROGRAM::NFSPROC3_MKNOD, args).await
    }

    /// `REMOVE` -- remove a non-directory entry (RFC 1813 sec. 3.3.12).
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that decodes. A non-OK NFS status
    /// is not an error here: it arrives inside the `Ok` reply.
    pub async fn remove(&self, args: &REMOVE3args<'_>) -> Result<REMOVE3res, T::Error> {
        self.call::<REMOVE3args<'_>, REMOVE3res>(NFS_PROGRAM::NFSPROC3_REMOVE, args).await
    }

    /// `RMDIR` -- remove a directory (RFC 1813 sec. 3.3.13).
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that decodes. A non-OK NFS status
    /// is not an error here: it arrives inside the `Ok` reply.
    pub async fn rmdir(&self, args: &RMDIR3args<'_>) -> Result<RMDIR3res, T::Error> {
        self.call::<RMDIR3args<'_>, RMDIR3res>(NFS_PROGRAM::NFSPROC3_RMDIR, args).await
    }

    /// `RENAME` -- rename a directory entry (RFC 1813 sec. 3.3.14).
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that decodes. A non-OK NFS status
    /// is not an error here: it arrives inside the `Ok` reply.
    pub async fn rename(&self, args: &RENAME3args<'_, '_>) -> Result<RENAME3res, T::Error> {
        self.call::<RENAME3args<'_, '_>, RENAME3res>(NFS_PROGRAM::NFSPROC3_RENAME, args).await
    }

    /// `LINK` -- create a hard link (RFC 1813 sec. 3.3.15).
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that decodes. A non-OK NFS status
    /// is not an error here: it arrives inside the `Ok` reply.
    pub async fn link(&self, args: &LINK3args<'_>) -> Result<LINK3res, T::Error> {
        self.call::<LINK3args<'_>, LINK3res>(NFS_PROGRAM::NFSPROC3_LINK, args).await
    }

    /// `READDIR` -- list a directory, names and file IDs only
    /// (RFC 1813 sec. 3.3.16).
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that decodes. A non-OK NFS status
    /// is not an error here: it arrives inside the `Ok` reply.
    pub async fn readdir(&self, args: &READDIR3args) -> Result<READDIR3res<'static>, T::Error> {
        self.call_resendable(NFS_PROGRAM::NFSPROC3_READDIR, args).await
    }

    /// `READDIRPLUS` -- list a directory with attributes and file handles
    /// (RFC 1813 sec. 3.3.17).
    ///
    /// Returns in one call what `READDIR` plus a `LOOKUP` and `GETATTR` per
    /// entry would, so it walks a tree far faster -- but servers may refuse it
    /// while still permitting plain `READDIR`.
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that decodes. A non-OK NFS status
    /// is not an error here: it arrives inside the `Ok` reply.
    pub async fn readdirplus(&self, args: &READDIRPLUS3args) -> Result<READDIRPLUS3res<'static>, T::Error> {
        self.call_resendable(NFS_PROGRAM::NFSPROC3_READDIRPLUS, args).await
    }

    /// `FSSTAT` -- dynamic filesystem statistics, such as free space
    /// (RFC 1813 sec. 3.3.18).
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that decodes. A non-OK NFS status
    /// is not an error here: it arrives inside the `Ok` reply.
    pub async fn fsstat(&self, args: &FSSTAT3args) -> Result<FSSTAT3res, T::Error> {
        self.call_resendable(NFS_PROGRAM::NFSPROC3_FSSTAT, args).await
    }

    /// `FSINFO` -- static filesystem limits, such as maximum read and write
    /// sizes (RFC 1813 sec. 3.3.19).
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that decodes. A non-OK NFS status
    /// is not an error here: it arrives inside the `Ok` reply.
    pub async fn fsinfo(&self, args: &FSINFO3args) -> Result<FSINFO3res, T::Error> {
        self.call_resendable(NFS_PROGRAM::NFSPROC3_FSINFO, args).await
    }

    /// `PATHCONF` -- POSIX pathname limits for a filesystem object
    /// (RFC 1813 sec. 3.3.20).
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that decodes. A non-OK NFS status
    /// is not an error here: it arrives inside the `Ok` reply.
    pub async fn pathconf(&self, args: &PATHCONF3args) -> Result<PATHCONF3res, T::Error> {
        self.call_resendable(NFS_PROGRAM::NFSPROC3_PATHCONF, args).await
    }

    /// `COMMIT` -- flush previously written unstable data to stable storage
    /// (RFC 1813 sec. 3.3.21).
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that decodes. A non-OK NFS status
    /// is not an error here: it arrives inside the `Ok` reply.
    pub async fn commit(&self, args: &COMMIT3args) -> Result<COMMIT3res, T::Error> {
        self.call_resendable(NFS_PROGRAM::NFSPROC3_COMMIT, args).await
    }

    /// Issue one NFSv3 procedure call against program 100003, version 3.
    ///
    /// Failures are traced with the procedure name before propagating. The
    /// error type belongs to the transport and cannot carry protocol context,
    /// but "which procedure" is the first question anyone asks of an RPC
    /// failure -- `NotFullyParsed` on a READDIRPLUS and on a GETATTR mean very
    /// different things.
    async fn call<C, R>(&self, proc: NFS_PROGRAM, args: &C) -> Result<R, T::Error>
    where
        R: Unpack,
        C: Pack + Send + Sync,
    {
        self.transport.call::<C, R>(PROGRAM, VERSION, proc as u32, args).await.inspect_err(|e| {
            tracing::debug!(procedure = %proc, error = %e, "NFSv3 call failed");
        })
    }

    /// [`call`](Self::call) for a request that may be sent twice: the
    /// transport is told that an `NFS3ERR_JUKEBOX` reply asks for that.
    async fn call_resendable<C, Ok, Fail>(&self, proc: NFS_PROGRAM, args: &C) -> Result<Nfs3Result<Ok, Fail>, T::Error>
    where
        Nfs3Result<Ok, Fail>: Unpack,
        C: Pack + Send + Sync,
    {
        self.transport.call_checked::<C, Nfs3Result<Ok, Fail>>(PROGRAM, VERSION, proc as u32, args, asks_again::<Ok, Fail>).await.inspect_err(|e| {
            tracing::debug!(procedure = %proc, error = %e, "NFSv3 call failed");
        })
    }
}

/// Whether a reply is the server asking for the request again
/// (`NFS3ERR_JUKEBOX`, RFC 1813 sec. 2.6).
fn asks_again<Ok, Fail>(reply: &Nfs3Result<Ok, Fail>) -> bool {
    matches!(reply, Nfs3Result::Err((nfsstat3::NFS3ERR_JUKEBOX, _)))
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- All 22 NFSv3 procedure number constants (RFC 1813 sec 3.3) ---

    #[test]
    fn all_22_procedure_constants_match_rfc_1813() {
        // RFC 1813 sec 3.3 defines exactly these 22 procedure numbers.
        assert_eq!(NFS_PROGRAM::NFSPROC3_NULL as u32, 0, "NULL (sec 3.3.0)");
        assert_eq!(NFS_PROGRAM::NFSPROC3_GETATTR as u32, 1, "GETATTR (sec 3.3.1)");
        assert_eq!(NFS_PROGRAM::NFSPROC3_SETATTR as u32, 2, "SETATTR (sec 3.3.2)");
        assert_eq!(NFS_PROGRAM::NFSPROC3_LOOKUP as u32, 3, "LOOKUP (sec 3.3.3)");
        assert_eq!(NFS_PROGRAM::NFSPROC3_ACCESS as u32, 4, "ACCESS (sec 3.3.4)");
        assert_eq!(NFS_PROGRAM::NFSPROC3_READLINK as u32, 5, "READLINK (sec 3.3.5)");
        assert_eq!(NFS_PROGRAM::NFSPROC3_READ as u32, 6, "READ (sec 3.3.6)");
        assert_eq!(NFS_PROGRAM::NFSPROC3_WRITE as u32, 7, "WRITE (sec 3.3.7)");
        assert_eq!(NFS_PROGRAM::NFSPROC3_CREATE as u32, 8, "CREATE (sec 3.3.8)");
        assert_eq!(NFS_PROGRAM::NFSPROC3_MKDIR as u32, 9, "MKDIR (sec 3.3.9)");
        assert_eq!(NFS_PROGRAM::NFSPROC3_SYMLINK as u32, 10, "SYMLINK (sec 3.3.10)");
        assert_eq!(NFS_PROGRAM::NFSPROC3_MKNOD as u32, 11, "MKNOD (sec 3.3.11)");
        assert_eq!(NFS_PROGRAM::NFSPROC3_REMOVE as u32, 12, "REMOVE (sec 3.3.12)");
        assert_eq!(NFS_PROGRAM::NFSPROC3_RMDIR as u32, 13, "RMDIR (sec 3.3.13)");
        assert_eq!(NFS_PROGRAM::NFSPROC3_RENAME as u32, 14, "RENAME (sec 3.3.14)");
        assert_eq!(NFS_PROGRAM::NFSPROC3_LINK as u32, 15, "LINK (sec 3.3.15)");
        assert_eq!(NFS_PROGRAM::NFSPROC3_READDIR as u32, 16, "READDIR (sec 3.3.16)");
        assert_eq!(NFS_PROGRAM::NFSPROC3_READDIRPLUS as u32, 17, "READDIRPLUS (sec 3.3.17)");
        assert_eq!(NFS_PROGRAM::NFSPROC3_FSSTAT as u32, 18, "FSSTAT (sec 3.3.18)");
        assert_eq!(NFS_PROGRAM::NFSPROC3_FSINFO as u32, 19, "FSINFO (sec 3.3.19)");
        assert_eq!(NFS_PROGRAM::NFSPROC3_PATHCONF as u32, 20, "PATHCONF (sec 3.3.20)");
        assert_eq!(NFS_PROGRAM::NFSPROC3_COMMIT as u32, 21, "COMMIT (sec 3.3.21)");
    }

    #[test]
    fn nfs_program_is_100003() {
        assert_eq!(PROGRAM, 100_003, "NFS program number must be 100003");
    }

    #[test]
    fn nfs_version_is_3() {
        assert_eq!(VERSION, 3, "NFS version must be 3");
    }
}
