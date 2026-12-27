//! Opens, byte-range locks and delegations.
//!
//! Everything here is made under a state-owner, an [`Nfs4Session`]. In
//! NFSv4.0 that owner carries a sequence the server checks, so operations
//! under one owner go one at a time. In a session it carries none, and they
//! may run concurrently.

use std::sync::atomic::{AtomicU64, Ordering};

use onc_rpc_client::RpcTransport;

use super::{IO_CHUNK, MinorVersion, Nfs4Client, Nfs4Error, READ_FILE_MAX_BYTES, check_status, fresh_verifier, take};
use crate::ops::ArgOp;
use crate::res::ResOpData;
use crate::session::Nfs4Session;
use crate::state::{LockRange, LockState, OpenState};
use crate::wire::{
    AttrRequest, CreateHow4, Fattr4, LockDenied4, LockOwner4, LockType4, Locker4, Nfs4FileInfo, Nfs4Status, OPEN4_RESULT_CONFIRM, OPEN4_SHARE_ACCESS_BOTH, OPEN4_SHARE_ACCESS_READ, OPEN4_SHARE_ACCESS_WRITE, OPEN4_SHARE_DENY_NONE, OpenClaim4, OpenDelegationType4, OpenFlag4, StableHow4, Stateid4,
    Verifier4,
};
use crate::wire_v41::OPEN4_SHARE_ACCESS_WANT_DELEG_MASK;

/// What to open and how: the arguments of OPEN that are the caller's to
/// choose (RFC 7530 sec. 16.16, RFC 8881 sec. 18.16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenRequest {
    /// `OPEN4_SHARE_ACCESS_*` bits, and from NFSv4.1 the
    /// `OPEN4_SHARE_ACCESS_WANT_*` bits that say what delegation is wanted.
    pub share_access: u32,
    /// `OPEN4_SHARE_DENY_*` bits.
    pub share_deny: u32,
    /// Whether to create the file, and how.
    pub openhow: OpenFlag4,
    /// What names the file. A claim by name is relative to the directory
    /// the open is sent with; a claim by filehandle is of the file itself.
    pub claim: OpenClaim4,
}

impl OpenRequest {
    /// Open the existing file `name` for reading.
    #[must_use]
    pub fn read(name: impl Into<String>) -> Self {
        Self { share_access: OPEN4_SHARE_ACCESS_READ, share_deny: OPEN4_SHARE_DENY_NONE, openhow: OpenFlag4::NoCreate, claim: OpenClaim4::Null(name.into()) }
    }

    /// Open the existing file `name` for writing.
    #[must_use]
    pub fn write(name: impl Into<String>) -> Self {
        Self { share_access: OPEN4_SHARE_ACCESS_WRITE, ..Self::read(name) }
    }

    /// Open the existing file `name` for reading and writing.
    #[must_use]
    pub fn read_write(name: impl Into<String>) -> Self {
        Self { share_access: OPEN4_SHARE_ACCESS_BOTH, ..Self::read(name) }
    }

    /// Open `name` for writing, creating it with `attrs` if it does not
    /// exist (`UNCHECKED4`): an existing file is opened as it is, except
    /// that a size of zero among `attrs` truncates it.
    #[must_use]
    pub fn create(name: impl Into<String>, attrs: Fattr4) -> Self {
        Self { openhow: OpenFlag4::Create(CreateHow4::Unchecked(attrs)), ..Self::write(name) }
    }

    /// Create `name` with `attrs` and open it for writing, failing with
    /// `NFS4ERR_EXIST` if it is already there (`GUARDED4`).
    #[must_use]
    pub fn create_new(name: impl Into<String>, attrs: Fattr4) -> Self {
        Self { openhow: OpenFlag4::Create(CreateHow4::Guarded(attrs)), ..Self::write(name) }
    }

    /// Create `name` exclusively and open it for writing (`EXCLUSIVE4`).
    ///
    /// The server stores the verifier with the file, so a retry of the same
    /// request after a lost reply opens the file it created instead of
    /// failing. No attributes can be given; set them afterwards.
    #[must_use]
    pub fn create_exclusive(name: impl Into<String>) -> Self {
        Self { openhow: OpenFlag4::Create(CreateHow4::Exclusive(fresh_verifier())), ..Self::write(name) }
    }

    /// Create `name` exclusively with `attrs` and open it for writing
    /// (`EXCLUSIVE4_1`, NFSv4.1 and later: RFC 8881 sec. 18.16.3).
    #[must_use]
    pub fn create_exclusive41(name: impl Into<String>, attrs: Fattr4) -> Self {
        Self { openhow: OpenFlag4::Create(CreateHow4::Exclusive41 { verifier: fresh_verifier(), attrs }), ..Self::write(name) }
    }

    /// Open the file the open is sent with, by its own filehandle
    /// (`CLAIM_FH`, NFSv4.1 and later), with these `OPEN4_SHARE_ACCESS_*`
    /// bits.
    #[must_use]
    pub const fn by_filehandle(share_access: u32) -> Self {
        Self { share_access, share_deny: OPEN4_SHARE_DENY_NONE, openhow: OpenFlag4::NoCreate, claim: OpenClaim4::Fh }
    }

    /// Reclaim an open the client held before the server restarted
    /// (`CLAIM_PREVIOUS`), with the delegation it held on the file.
    ///
    /// Sent with the file's own filehandle, during the server's grace
    /// period.
    #[must_use]
    pub const fn reclaim(share_access: u32, delegation: OpenDelegationType4) -> Self {
        Self { share_access, share_deny: OPEN4_SHARE_DENY_NONE, openhow: OpenFlag4::NoCreate, claim: OpenClaim4::Previous(delegation) }
    }

    /// The same request with these `OPEN4_SHARE_DENY_*` bits.
    #[must_use]
    pub const fn deny(mut self, share_deny: u32) -> Self {
        self.share_deny = share_deny;
        self
    }

    /// The same request with these `OPEN4_SHARE_ACCESS_WANT_*` bits
    /// (NFSv4.1 and later): which delegation the client would like, or that
    /// it wants none.
    #[must_use]
    pub const fn want(mut self, want: u32) -> Self {
        self.share_access |= want;
        self
    }

    /// The same request claiming the file differently.
    #[must_use]
    pub fn claim(mut self, claim: OpenClaim4) -> Self {
        self.claim = claim;
        self
    }

    /// The first minor version that can carry this request.
    #[must_use]
    pub const fn min_minor_version(&self) -> MinorVersion {
        let v41_claim = matches!(self.claim, OpenClaim4::Fh | OpenClaim4::DelegCurFh(_) | OpenClaim4::DelegPrevFh);
        let v41_create = matches!(self.openhow, OpenFlag4::Create(CreateHow4::Exclusive41 { .. }));
        // Everything above the two access bits was added by NFSv4.1.
        let v41_access = self.share_access & !OPEN4_SHARE_ACCESS_BOTH != 0;
        if v41_claim || v41_create || v41_access { MinorVersion::V41 } else { MinorVersion::V40 }
    }
}

impl<T: RpcTransport> Nfs4Client<T> {
    // -----------------------------------------------------------------------
    // NFSv4.0 client identity
    // -----------------------------------------------------------------------

    /// Establish an NFSv4.0 client ID via SETCLIENTID +
    /// `SETCLIENTID_CONFIRM` (RFC 7530 sec. 16.33-34).
    ///
    /// `client_name` identifies this client instance to the server and names
    /// its open-owner. `callback_addr` is a universal address the server
    /// could reach the client at; give `"0.0.0.0.0.0"` when there is none,
    /// and the server will not delegate. Use
    /// [`establish_with_callback`](Self::establish_with_callback) to choose
    /// the callback program and identifier too.
    ///
    /// Every call sends a new verifier, so each owner is a new incarnation
    /// of `client_name`: once it is confirmed the server discards whatever
    /// open and lock state an earlier one under that name left behind
    /// (RFC 7530 sec. 16.33.5). That is what lets a caller recover from a
    /// sequence-id mismatch by establishing again. A constant verifier would
    /// do the opposite -- the server would treat the new owner as the old
    /// incarnation and keep its stale state.
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` in a session, where `EXCHANGE_ID` took
    /// SETCLIENTID's place; otherwise `Nfs4Error::Rpc`, `Nfs4Error::Status`
    /// or `Nfs4Error::MissingResult`.
    pub async fn establish(&self, client_name: &str, callback_addr: &str) -> Result<Nfs4Session, Nfs4Error<T::Error>> {
        self.establish_with_callback(client_name, crate::cb::NFS4_CALLBACK_PROGRAM, "tcp", callback_addr, 1).await
    }

    /// [`establish`](Self::establish), choosing where and how the server
    /// calls back: the RPC program number, the network ID and universal
    /// address (RFC 5665), and the `callback_ident` the server will put in
    /// every `CB_COMPOUND` so the client can tell its client IDs apart.
    ///
    /// # Errors
    ///
    /// As [`establish`](Self::establish).
    pub async fn establish_with_callback(&self, client_name: &str, cb_program: u32, cb_netid: &str, cb_addr: &str, callback_ident: u32) -> Result<Nfs4Session, Nfs4Error<T::Error>> {
        self.require_v40()?;
        // Step 1: SETCLIENTID -- negotiate a clientid.
        let ops = vec![ArgOp::Setclientid { client_verifier: fresh_verifier(), client_id: client_name.as_bytes().to_vec(), cb_program, cb_netid: cb_netid.to_owned(), cb_addr: cb_addr.to_owned(), callback_ident }];
        let mut res = self.run(ops).await?;
        let ResOpData::Setclientid { clientid, confirm_verifier } = take(&mut res, 0) else {
            return Err(Nfs4Error::MissingResult);
        };
        let mut owner = Nfs4Session::new(clientid, confirm_verifier, client_name.as_bytes());

        // Step 2: SETCLIENTID_CONFIRM -- lock in the clientid.
        let _res = self.run(vec![ArgOp::SetclientidConfirm { clientid, verifier: confirm_verifier }]).await?;
        owner.mark_confirmed();
        Ok(owner)
    }

    /// Establish again after `NFS4ERR_STALE_CLIENTID`.
    ///
    /// Issues a new SETCLIENTID + `SETCLIENTID_CONFIRM` sequence and returns
    /// a new owner; the caller drops the old one. All prior open/lock state
    /// is invalidated by the server -- the consumer must re-open files.
    ///
    /// # Errors
    ///
    /// As [`establish`](Self::establish).
    pub async fn re_establish(&self, client_name: &str, callback_addr: &str) -> Result<Nfs4Session, Nfs4Error<T::Error>> {
        // The server treats this as a fresh client.
        self.establish(client_name, callback_addr).await
    }

    // -----------------------------------------------------------------------
    // Opens
    // -----------------------------------------------------------------------

    /// OPEN a file (RFC 7530 sec. 16.16, RFC 8881 sec. 18.16).
    ///
    /// `fh` is the directory for a request that names the file, and the
    /// file itself for one that claims it by filehandle. Issues PUTFH, OPEN,
    /// GETFH and GETATTR in one COMPOUND and returns the open with the
    /// file's attributes. In NFSv4.0, `OPEN_CONFIRM` follows when the server
    /// asks for it.
    ///
    /// The delegation the server granted, if any, is in the returned state.
    /// A client that takes one must be able to give it back when the server
    /// recalls it: see [`delegreturn`](Self::delegreturn).
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` when the request needs a later version
    /// than the client speaks; otherwise `Nfs4Error::Rpc`,
    /// `Nfs4Error::Status` or `Nfs4Error::MissingResult`.
    pub async fn open(&self, owner: &Nfs4Session, fh: &[u8], request: OpenRequest) -> Result<(OpenState, Nfs4FileInfo), Nfs4Error<T::Error>> {
        self.require(request.min_minor_version())?;
        let OpenRequest { share_access, share_deny, openhow, claim } = request;
        let ops = vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Open { seqid: owner.current_seqid(), share_access, share_deny, owner: owner.open_owner().clone(), openhow, claim }, ArgOp::Getfh, ArgOp::Getattr(AttrRequest::shell_attrs())];
        let mut res = self.compound(ops).await?;
        // Index 1 is OPEN. If PUTFH failed it never ran and the seqid is
        // unspent.
        owner.record_outcome(&res, 1);
        check_status(res.status)?;

        let (ResOpData::Open { stateid, rflags, delegation, .. }, ResOpData::Fh(file_fh), ResOpData::Getattr(attrs)) = (take(&mut res, 1), take(&mut res, 2), take(&mut res, 3)) else {
            return Err(Nfs4Error::MissingResult);
        };
        // The want bits asked for a delegation; what the open holds is the
        // access bits.
        let mut open_state = OpenState { stateid, fh: file_fh, share_access: share_access & !OPEN4_SHARE_ACCESS_WANT_DELEG_MASK & OPEN4_SHARE_ACCESS_BOTH, share_deny, delegation, confirmed: false };

        // RFC 7530 sec. 16.18: a server that has not seen this open-owner
        // before asks for the open to be confirmed. Sessions made that
        // unnecessary, and a v4.1 server must not ask (RFC 8881 sec. 18.16.3).
        if rflags & OPEN4_RESULT_CONFIRM != 0 && !owner.is_sessioned() {
            let confirm = vec![ArgOp::Putfh(open_state.fh.clone()), ArgOp::OpenConfirm { stateid: open_state.stateid, seqid: owner.current_seqid() }];
            let mut cres = self.compound(confirm).await?;
            owner.record_outcome(&cres, 1);
            check_status(cres.status)?;
            // OPEN_CONFIRM returns an updated stateid.
            if let ResOpData::Stateid(confirmed) = take(&mut cres, 1) {
                open_state.stateid = confirmed;
            }
        }
        open_state.confirmed = true;
        Ok((open_state, Nfs4FileInfo::from(*attrs)))
    }

    /// Open a file for reading.
    ///
    /// # Errors
    ///
    /// As [`open`](Self::open).
    pub async fn open_read(&self, owner: &Nfs4Session, dir_fh: &[u8], name: &str) -> Result<(OpenState, Nfs4FileInfo), Nfs4Error<T::Error>> {
        self.open(owner, dir_fh, OpenRequest::read(name)).await
    }

    /// Open a file for writing.
    ///
    /// # Errors
    ///
    /// As [`open`](Self::open).
    pub async fn open_write(&self, owner: &Nfs4Session, dir_fh: &[u8], name: &str) -> Result<(OpenState, Nfs4FileInfo), Nfs4Error<T::Error>> {
        self.open(owner, dir_fh, OpenRequest::write(name)).await
    }

    /// Open a file for read+write.
    ///
    /// # Errors
    ///
    /// As [`open`](Self::open).
    pub async fn open_rw(&self, owner: &Nfs4Session, dir_fh: &[u8], name: &str) -> Result<(OpenState, Nfs4FileInfo), Nfs4Error<T::Error>> {
        self.open(owner, dir_fh, OpenRequest::read_write(name)).await
    }

    /// Reclaim an open after a server restart, during its grace period
    /// (`CLAIM_PREVIOUS`, RFC 7530 sec. 9.6.2).
    ///
    /// `held` is the open as it was before the restart: the file, the
    /// access and deny modes, and the delegation that came with it are
    /// claimed again as they were. `owner` is the new owner, from the client
    /// ID established since.
    ///
    /// # Errors
    ///
    /// As [`open`](Self::open); `NFS4ERR_NO_GRACE` once the grace period is
    /// over.
    pub async fn reclaim_open(&self, owner: &Nfs4Session, held: &OpenState) -> Result<OpenState, Nfs4Error<T::Error>> {
        // Only a delegation that was held can be claimed; "none, and here
        // is why" is none.
        let delegation = match held.delegation.delegation_type() {
            OpenDelegationType4::NoneExt => OpenDelegationType4::None,
            kind => kind,
        };
        self.open(owner, &held.fh, OpenRequest::reclaim(held.share_access, delegation).deny(held.share_deny)).await.map(|(state, _)| state)
    }

    /// Close an opened file (RFC 7530 sec. 16.2).
    ///
    /// Releases the open stateid on the server. The open state should not
    /// be used after this call.
    ///
    /// # Errors
    ///
    /// Returns `Nfs4Error::Rpc` or `Nfs4Error::Status`.
    pub async fn close_file(&self, owner: &Nfs4Session, open_state: &OpenState) -> Result<(), Nfs4Error<T::Error>> {
        let res = self.compound(vec![ArgOp::Putfh(open_state.fh.clone()), ArgOp::Close { seqid: owner.current_seqid(), stateid: open_state.stateid }]).await?;
        owner.record_outcome(&res, 1);
        check_status(res.status)
    }

    /// `OPEN_DOWNGRADE` -- give up some of an open's access (RFC 7530
    /// sec. 16.19).
    ///
    /// The new modes must be ones the file was opened with before: this
    /// undoes an upgrade, it does not grant anything. On success
    /// `open_state` holds the new stateid and modes; the stateid is also
    /// returned.
    ///
    /// # Errors
    ///
    /// Returns `Nfs4Error::Rpc`, `Nfs4Error::Status` or
    /// `Nfs4Error::MissingResult`.
    pub async fn open_downgrade(&self, owner: &Nfs4Session, open_state: &mut OpenState, share_access: u32, share_deny: u32) -> Result<Stateid4, Nfs4Error<T::Error>> {
        let mut res = self.compound(vec![ArgOp::Putfh(open_state.fh.clone()), ArgOp::OpenDowngrade { stateid: open_state.stateid, seqid: owner.current_seqid(), share_access, share_deny }]).await?;
        owner.record_outcome(&res, 1);
        check_status(res.status)?;
        let ResOpData::Stateid(stateid) = take(&mut res, 1) else {
            return Err(Nfs4Error::MissingResult);
        };
        open_state.stateid = stateid;
        open_state.share_access = share_access;
        open_state.share_deny = share_deny;
        Ok(stateid)
    }

    // -----------------------------------------------------------------------
    // Reading and writing an open file
    // -----------------------------------------------------------------------

    /// Read file data using an open stateid (RFC 7530 sec. 16.23).
    ///
    /// Unlike `read_chunk`, which uses the anonymous stateid, this reads
    /// with proper share-reservation semantics. Returns `(data, eof)`.
    ///
    /// # Errors
    ///
    /// Returns `Nfs4Error::Rpc`, `Nfs4Error::Status` or
    /// `Nfs4Error::MissingResult`.
    pub async fn read_via_open(&self, open_state: &OpenState, offset: u64, count: u32) -> Result<(Vec<u8>, bool), Nfs4Error<T::Error>> {
        self.read_at(&open_state.fh, open_state.stateid, offset, count).await
    }

    /// Write file data using an open stateid (RFC 7530 sec. 16.36).
    ///
    /// Returns `(count, committed, writeverf)`.
    ///
    /// # Errors
    ///
    /// Returns `Nfs4Error::Rpc`, `Nfs4Error::Status` or
    /// `Nfs4Error::MissingResult`.
    pub async fn write_via_open(&self, open_state: &OpenState, offset: u64, stable: StableHow4, data: &[u8]) -> Result<(u32, StableHow4, Verifier4), Nfs4Error<T::Error>> {
        self.write_at(&open_state.fh, open_state.stateid, offset, stable, data).await
    }

    /// Read an entire file via OPEN + READ loop + CLOSE.
    ///
    /// Opens the file for reading, reads until EOF in 64 KiB chunks, then
    /// closes. Returns `(file_data, file_info)`. CLOSE is sent whether or
    /// not the reads succeed, so a failed transfer does not leave the open
    /// behind until the lease expires; a CLOSE error after a successful read
    /// is ignored, since the data is already in hand.
    ///
    /// Files larger than [`READ_FILE_MAX_BYTES`] fail with
    /// [`Nfs4Error::TooLarge`]: the server controls both the data and the
    /// end-of-file flag, so neither can be the only bound on the allocation.
    ///
    /// # Errors
    ///
    /// As [`open`](Self::open), plus `Nfs4Error::TooLarge`.
    pub async fn read_file(&self, owner: &Nfs4Session, dir_fh: &[u8], name: &str) -> Result<(Vec<u8>, Nfs4FileInfo), Nfs4Error<T::Error>> {
        let (open_state, info) = self.open_read(owner, dir_fh, name).await?;
        let data = self.read_open_file(&open_state).await;
        drop(self.close_file(owner, &open_state).await);
        Ok((data?, info))
    }

    /// The READ loop behind [`read_file`](Self::read_file).
    async fn read_open_file(&self, open_state: &OpenState) -> Result<Vec<u8>, Nfs4Error<T::Error>> {
        let mut data = Vec::new();
        let mut offset = 0u64;
        loop {
            let (chunk, eof) = self.read_via_open(open_state, offset, IO_CHUNK).await?;
            if data.len().saturating_add(chunk.len()) > READ_FILE_MAX_BYTES {
                return Err(Nfs4Error::TooLarge { limit: READ_FILE_MAX_BYTES });
            }
            offset += chunk.len() as u64;
            data.extend_from_slice(&chunk);
            if eof || chunk.is_empty() {
                return Ok(data);
            }
        }
    }

    /// Write data to a file via OPEN + WRITE loop + CLOSE.
    ///
    /// Opens the file for writing and writes in 64 KiB chunks, each
    /// `FILE_SYNC4`: the data is on stable storage when each reply arrives,
    /// so there is no COMMIT to fail and no write verifier to watch for a
    /// server restart. A short write is legal, so the offset advances by the
    /// count the server accepted and the rest is resent; a write that
    /// accepts nothing fails with [`Nfs4Error::WriteStalled`].
    ///
    /// Returns the file's attributes after the write. CLOSE is sent whether
    /// or not the writes succeed; a CLOSE error after a successful write is
    /// ignored, since the data is already durable.
    ///
    /// # Errors
    ///
    /// As [`open`](Self::open), plus `Nfs4Error::WriteStalled`.
    pub async fn write_file(&self, owner: &Nfs4Session, dir_fh: &[u8], name: &str, data: &[u8]) -> Result<Nfs4FileInfo, Nfs4Error<T::Error>> {
        let (open_state, _) = self.open_write(owner, dir_fh, name).await?;
        let info = match self.write_open_file(&open_state, data).await {
            Ok(()) => self.getattr(open_state.fh()).await,
            Err(e) => Err(e),
        };
        drop(self.close_file(owner, &open_state).await);
        info
    }

    /// The WRITE loop behind [`write_file`](Self::write_file).
    async fn write_open_file(&self, open_state: &OpenState, data: &[u8]) -> Result<(), Nfs4Error<T::Error>> {
        let mut offset = 0usize;
        while let Some(rest) = data.get(offset..).filter(|rest| !rest.is_empty()) {
            let chunk = rest.get(..rest.len().min(IO_CHUNK as usize)).unwrap_or(rest);
            let (count, _committed, _verf) = self.write_via_open(open_state, offset as u64, StableHow4::FileSync, chunk).await?;
            let accepted = (count as usize).min(chunk.len());
            if accepted == 0 {
                return Err(Nfs4Error::WriteStalled { offset: offset as u64 });
            }
            offset += accepted;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Byte-range locks (RFC 7530 sec. 16.10-16.12)
    // -----------------------------------------------------------------------

    /// Acquire a byte-range lock on an opened file (RFC 7530 sec. 16.10).
    ///
    /// Issues PUTFH + LOCK in one COMPOUND, creating a new lock-owner tied
    /// to the open stateid. In NFSv4.0 that LOCK carries two sequence ids
    /// (RFC 7530 sec. 9.1.7): `open_seqid` continues the open-owner's
    /// sequence and is recorded against `owner`, while `lock_seqid` starts
    /// the new lock-owner's own sequence. The returned [`LockState`] carries
    /// that sequence for [`lock_more`](Self::lock_more) and
    /// [`unlock`](Self::unlock).
    ///
    /// Each call uses a lock-owner name not used before in this process, so
    /// its sequence always starts fresh.
    ///
    /// # Errors
    ///
    /// [`Nfs4Error::Denied`] with the conflicting lock when one is held;
    /// otherwise `Nfs4Error::Rpc`, `Nfs4Error::Status` or
    /// `Nfs4Error::MissingResult`.
    pub async fn lock(&self, owner: &Nfs4Session, open_state: &OpenState, locktype: LockType4, offset: u64, length: u64) -> Result<LockState, Nfs4Error<T::Error>> {
        self.lock_new_owner(owner, open_state, locktype, offset, length, false).await
    }

    /// Reclaim a byte-range lock after a server restart, during its grace
    /// period (RFC 7530 sec. 9.6.2). The open it belongs to is reclaimed
    /// first.
    ///
    /// # Errors
    ///
    /// As [`lock`](Self::lock); `NFS4ERR_NO_GRACE` once the grace period is
    /// over.
    pub async fn reclaim_lock(&self, owner: &Nfs4Session, open_state: &OpenState, locktype: LockType4, offset: u64, length: u64) -> Result<LockState, Nfs4Error<T::Error>> {
        self.lock_new_owner(owner, open_state, locktype, offset, length, true).await
    }

    async fn lock_new_owner(&self, owner: &Nfs4Session, open_state: &OpenState, locktype: LockType4, offset: u64, length: u64, reclaim: bool) -> Result<LockState, Nfs4Error<T::Error>> {
        static LOCK_OWNERS: AtomicU64 = AtomicU64::new(0);
        let mut name = owner.open_owner().owner.clone();
        name.extend_from_slice(format!("-lock-{}", LOCK_OWNERS.fetch_add(1, Ordering::Relaxed)).as_bytes());
        let lock_owner = LockOwner4 { clientid: owner.clientid(), owner: name };
        // In a session neither sequence means anything, and both are sent
        // as zero (RFC 8881 sec. 8.13).
        let first_seqid = if owner.is_sessioned() { 0 } else { LockState::INITIAL_SEQID };
        let locker = Locker4::NewLockOwner { open_seqid: owner.current_seqid(), open_stateid: open_state.stateid, lock_seqid: first_seqid, lock_owner: lock_owner.clone() };
        let mut res = self.compound(vec![ArgOp::Putfh(open_state.fh.clone()), ArgOp::Lock { locktype, reclaim, offset, length, locker }]).await?;
        owner.record_outcome(&res, 1);
        let lock_stateid = Self::lock_result(&mut res)?;
        // The LOCK spent the first seqid of the new lock-owner's sequence.
        let seqid = if owner.is_sessioned() { 0 } else { LockState::INITIAL_SEQID.wrapping_add(1) };
        Ok(LockState { lock_stateid, lock_owner, seqid, ranges: vec![LockRange { offset, length, locktype }] })
    }

    /// Acquire another byte range under a lock-owner that already holds one
    /// (RFC 7530 sec. 16.10).
    ///
    /// On success the new lock stateid and the range are recorded in
    /// `lock_state`.
    ///
    /// # Errors
    ///
    /// As [`lock`](Self::lock).
    pub async fn lock_more(&self, fh: &[u8], lock_state: &mut LockState, locktype: LockType4, offset: u64, length: u64) -> Result<Stateid4, Nfs4Error<T::Error>> {
        let locker = Locker4::ExistLockOwner { lock_stateid: lock_state.lock_stateid, lock_seqid: lock_state.seqid };
        let mut res = self.compound(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Lock { locktype, reclaim: false, offset, length, locker }]).await?;
        if !self.in_session() {
            lock_state.record_outcome(&res, 1);
        }
        let stateid = Self::lock_result(&mut res)?;
        lock_state.lock_stateid = stateid;
        lock_state.ranges.push(LockRange { offset, length, locktype });
        Ok(stateid)
    }

    /// The lock stateid from a LOCK reply, or the lock that stood in the way.
    fn lock_result(res: &mut crate::res::CompoundRes) -> Result<Stateid4, Nfs4Error<T::Error>> {
        match take(res, 1) {
            ResOpData::LockDenied(held) if res.nfs_status() == Nfs4Status::Denied => Err(Nfs4Error::Denied(Box::new(held))),
            ResOpData::Stateid(stateid) if res.status == 0 => Ok(stateid),
            _ => {
                check_status(res.status)?;
                Err(Nfs4Error::MissingResult)
            },
        }
    }

    /// Release a byte-range lock (RFC 7530 sec. 16.12).
    ///
    /// Issues PUTFH + LOCKU with the lock-owner's seqid from `lock_state`,
    /// then records the outcome there: the sequence advances per RFC 7530
    /// sec. 9.1.7, and on success the new lock stateid replaces the old one
    /// and the released range is dropped from `ranges`. Returns the new lock
    /// stateid.
    ///
    /// # Errors
    ///
    /// Returns `Nfs4Error::Rpc`, `Nfs4Error::Status` or
    /// `Nfs4Error::MissingResult`.
    pub async fn unlock(&self, fh: &[u8], lock_state: &mut LockState, locktype: LockType4, offset: u64, length: u64) -> Result<Stateid4, Nfs4Error<T::Error>> {
        let mut res = self.compound(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Locku { locktype, seqid: lock_state.seqid, lock_stateid: lock_state.lock_stateid, offset, length }]).await?;
        if !self.in_session() {
            lock_state.record_outcome(&res, 1);
        }
        check_status(res.status)?;
        let ResOpData::Stateid(stateid) = take(&mut res, 1) else {
            return Err(Nfs4Error::MissingResult);
        };
        lock_state.lock_stateid = stateid;
        lock_state.ranges.retain(|r| (r.offset, r.length) != (offset, length));
        Ok(stateid)
    }

    /// Test for a byte-range lock without acquiring it (RFC 7530
    /// sec. 16.11).
    ///
    /// Issues PUTFH + LOCKT. Returns `None` if `lock_owner` could take the
    /// lock, and the lock that stands in its way if not.
    ///
    /// The server leaves the locks `lock_owner` itself holds out of the
    /// test, so who asks matters: pass the [`LockState::lock_owner`] of a
    /// lock already held to ask on its owner's behalf, or
    /// [`Nfs4Session::lock_owner`] for an owner that holds none.
    ///
    /// # Errors
    ///
    /// Returns `Nfs4Error::Rpc` or `Nfs4Error::Status`.
    pub async fn test_lock(&self, fh: &[u8], lock_owner: &LockOwner4, locktype: LockType4, offset: u64, length: u64) -> Result<Option<LockDenied4>, Nfs4Error<T::Error>> {
        let mut res = self.compound(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Lockt { locktype, offset, length, owner: lock_owner.clone() }]).await?;
        match take(&mut res, 1) {
            ResOpData::LockDenied(held) if res.nfs_status() == Nfs4Status::Denied => Ok(Some(held)),
            _ => check_status(res.status).map(|()| None),
        }
    }

    /// Release all state associated with a lock owner (RFC 7530
    /// sec. 16.37).
    ///
    /// Should be called after all locks for the owner have been released
    /// via LOCKU. In a session there is nothing to send: the operation was
    /// removed, and the server frees a lock-owner's state with its last lock
    /// (RFC 8881 sec. 18.58), so this succeeds without a round trip.
    ///
    /// # Errors
    ///
    /// Returns `Nfs4Error::Rpc` or `Nfs4Error::Status`.
    pub async fn release_lockowner(&self, lock_owner: LockOwner4) -> Result<(), Nfs4Error<T::Error>> {
        if self.in_session() {
            return Ok(());
        }
        self.run(vec![ArgOp::ReleaseLockowner { lock_owner }]).await.map(drop)
    }

    // -----------------------------------------------------------------------
    // Delegations
    // -----------------------------------------------------------------------

    /// Return a delegation to the server (RFC 7530 sec. 16.6).
    ///
    /// Issues PUTFH + DELEGRETURN. Call it when the delegation is no longer
    /// needed, and promptly when the server recalls it: a server that gets
    /// no DELEGRETURN within the lease period revokes the delegation.
    ///
    /// # Errors
    ///
    /// Returns `Nfs4Error::Rpc` or `Nfs4Error::Status`.
    pub async fn delegreturn(&self, fh: &[u8], stateid: Stateid4) -> Result<(), Nfs4Error<T::Error>> {
        self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Delegreturn { stateid }]).await.map(drop)
    }

    /// DELEGPURGE -- give up every delegation the client held before it
    /// restarted and has not reclaimed (RFC 7530 sec. 16.5).
    ///
    /// # Errors
    ///
    /// Returns `Nfs4Error::Rpc` or `Nfs4Error::Status`.
    pub async fn delegpurge(&self, clientid: u64) -> Result<(), Nfs4Error<T::Error>> {
        self.run(vec![ArgOp::Delegpurge { clientid }]).await.map(drop)
    }
}
