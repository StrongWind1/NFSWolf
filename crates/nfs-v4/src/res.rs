//! COMPOUND replies: every operation's result and its decoding.
//!
//! [`ResOpData`] carries what each operation returns: the RFC's
//! `<OP>4resok` structure for a success, and for the few operations whose
//! reply has a body on a failure status, that body.

use std::io::Read;

use onc_xdr::Unpack;

use crate::attr::Fattr4Decoded;
use crate::ops::{
    OP_ACCESS, OP_ALLOCATE, OP_BACKCHANNEL_CTL, OP_BIND_CONN_TO_SESSION, OP_CLONE, OP_CLOSE, OP_COMMIT, OP_COPY, OP_COPY_NOTIFY, OP_CREATE, OP_CREATE_SESSION, OP_DEALLOCATE, OP_DELEGPURGE, OP_DELEGRETURN, OP_DESTROY_CLIENTID, OP_DESTROY_SESSION, OP_EXCHANGE_ID, OP_FREE_STATEID,
    OP_GET_DIR_DELEGATION, OP_GETATTR, OP_GETDEVICEINFO, OP_GETDEVICELIST, OP_GETFH, OP_GETXATTR, OP_ILLEGAL, OP_IO_ADVISE, OP_LAYOUT_WCC, OP_LAYOUTCOMMIT, OP_LAYOUTERROR, OP_LAYOUTGET, OP_LAYOUTRETURN, OP_LAYOUTSTATS, OP_LINK, OP_LISTXATTRS, OP_LOCK, OP_LOCKT, OP_LOCKU, OP_LOOKUP, OP_LOOKUPP,
    OP_NVERIFY, OP_OFFLOAD_CANCEL, OP_OFFLOAD_STATUS, OP_OPEN, OP_OPEN_CONFIRM, OP_OPEN_DOWNGRADE, OP_OPENATTR, OP_PUTFH, OP_PUTPUBFH, OP_PUTROOTFH, OP_READ, OP_READ_PLUS, OP_READDIR, OP_READLINK, OP_RECLAIM_COMPLETE, OP_RELEASE_LOCKOWNER, OP_REMOVE, OP_REMOVEXATTR, OP_RENAME, OP_RENEW,
    OP_RESTOREFH, OP_SAVEFH, OP_SECINFO, OP_SECINFO_NO_NAME, OP_SEEK, OP_SEQUENCE, OP_SET_SSV, OP_SETATTR, OP_SETCLIENTID, OP_SETCLIENTID_CONFIRM, OP_SETXATTR, OP_TEST_STATEID, OP_VERIFY, OP_WANT_DELEGATION, OP_WRITE, OP_WRITE_SAME,
};
use crate::wire::{ChangeInfo4, Fattr4, LockDenied4, Netaddr4, Nfs4Status, NfsTime4, OpenDelegation4, RPCSEC_GSS, SecInfoEntry, StableHow4, Stateid4, Verifier4};
use crate::wire_v41::{ChannelAttrs4, ChannelDirFromServer4, DeviceAddr4, DeviceId4, GetDirDelegation4, Layout4, NfsImplId4, ServerOwner4, SessionId4, StateProtect4R};
use crate::wire_v42::{CopyRequirements4, Netloc4, ReadPlusContent, WriteResponse4};
use crate::xdr::Dec;

/// One entry of a READDIR reply (`entry4`, RFC 7530 sec. 16.24).
#[derive(Debug, Clone)]
pub struct DirEntry4 {
    /// Where a later READDIR resumes after this entry.
    pub cookie: u64,
    /// The entry's name, exactly as the server sent it.
    ///
    /// Bytes, not text: `component4` is an `opaque<>` under its typedefs
    /// (RFC 7530 sec. 2.1), and a server that does not interpret names
    /// stores and compares them octet by octet (sec. 12.3, sec. 12.8). These
    /// bytes name the entry in a later LOOKUP, REMOVE or RENAME; a decoded
    /// and re-encoded string might not.
    pub name: Vec<u8>,
    /// The attributes the request asked for, when the server returned any.
    pub attrs: Option<Fattr4Decoded>,
}

/// What one operation of a COMPOUND returned.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub enum ResOpData {
    /// The operation returns nothing but its status, or failed with a status
    /// that carries no body.
    #[default]
    None,

    // --- NFSv4.0 ---
    /// ACCESS: which rights the server checks, and which the caller has.
    Access {
        /// Rights the server could evaluate.
        supported: u32,
        /// Rights the caller has, among those asked for.
        access: u32,
    },
    /// CLOSE, `OPEN_CONFIRM`, `OPEN_DOWNGRADE`, LOCK, LOCKU: the updated
    /// stateid.
    Stateid(Stateid4),
    /// COMMIT: the write verifier.
    CommitVerf(Verifier4),
    /// CREATE: the directory's change and the attributes that were set.
    Create {
        /// Change to the directory.
        cinfo: ChangeInfo4,
        /// Attributes the server set on the new object.
        attrset: Vec<u32>,
    },
    /// GETATTR: the attributes.
    Getattr(Box<Fattr4Decoded>),
    /// GETFH: the current filehandle.
    Fh(Vec<u8>),
    /// LINK, REMOVE, SETXATTR, REMOVEXATTR: the change to the directory or
    /// file.
    ChangeInfo(ChangeInfo4),
    /// LOCK or LOCKT failed with `NFS4ERR_DENIED`: the conflicting lock.
    LockDenied(LockDenied4),
    /// OPEN: the open stateid and what came with it.
    Open {
        /// The open stateid.
        stateid: Stateid4,
        /// Change to the directory, for an open by name.
        cinfo: ChangeInfo4,
        /// `OPEN4_RESULT_*` bits.
        rflags: u32,
        /// Attributes the server set on a created file.
        attrset: Vec<u32>,
        /// The delegation granted, or why none was.
        delegation: OpenDelegation4,
    },
    /// READ: the bytes and whether the file ends there.
    Read {
        /// True when the read reached the end of the file.
        eof: bool,
        /// The bytes.
        data: Vec<u8>,
    },
    /// READDIR: one page of entries.
    Readdir {
        /// The verifier to send with the next page's request.
        cookieverf: Verifier4,
        /// The entries.
        entries: Vec<DirEntry4>,
        /// True when this is the last page.
        eof: bool,
    },
    /// READLINK: the link's target, as bytes. `linktext4` is `opaque<>`
    /// (RFC 7530 sec. 2.1) and its contents need not be UTF-8 (sec. 12.4).
    Readlink(Vec<u8>),
    /// RENAME: the changes to both directories.
    RenameInfo {
        /// Change to the directory the name left.
        source: ChangeInfo4,
        /// Change to the directory the name entered.
        target: ChangeInfo4,
    },
    /// SECINFO and `SECINFO_NO_NAME`: the security flavors accepted.
    SecFlavors(Vec<SecInfoEntry>),
    /// SETATTR: the attributes that were set. Present on failure too, where
    /// it names the attributes set before the one that failed.
    Bitmap(Vec<u32>),
    /// SETCLIENTID: the client ID to confirm.
    Setclientid {
        /// The client ID.
        clientid: u64,
        /// The verifier to pass to `SETCLIENTID_CONFIRM`.
        confirm_verifier: Verifier4,
    },
    /// SETCLIENTID failed with `NFS4ERR_CLID_INUSE`: the address of the
    /// client that holds the ID.
    ClientIdInUse(Netaddr4),
    /// WRITE: what was written.
    WriteRes {
        /// Bytes written; may be fewer than sent.
        count: u32,
        /// How durably they were written.
        committed: StableHow4,
        /// The write verifier.
        writeverf: Verifier4,
    },

    // --- NFSv4.1 ---
    /// `BIND_CONN_TO_SESSION`: what the connection now serves.
    BindConnToSession {
        /// The session.
        sessionid: SessionId4,
        /// The channels the server bound the connection to.
        dir: ChannelDirFromServer4,
        /// Whether the connection is in RDMA mode.
        use_rdma: bool,
    },
    /// `EXCHANGE_ID`: the client ID and the server's identity.
    ExchangeId {
        /// The client ID.
        clientid: u64,
        /// The sequence number for the client ID's first `CREATE_SESSION`.
        sequenceid: u32,
        /// `EXCHGID4_FLAG_*` bits the server set.
        flags: u32,
        /// The state protection the server granted.
        state_protect: StateProtect4R,
        /// The server's identity, for trunking decisions.
        server_owner: ServerOwner4,
        /// The scope within which the server's identifiers are comparable.
        server_scope: Vec<u8>,
        /// The server implementation's name for itself, if it gave one.
        impl_id: Option<NfsImplId4>,
    },
    /// `CREATE_SESSION`: the session and its negotiated limits.
    CreateSession {
        /// The session.
        sessionid: SessionId4,
        /// The client ID's sequence number, echoed.
        sequence: u32,
        /// `CREATE_SESSION4_FLAG_*` bits the server accepted.
        flags: u32,
        /// Limits on the fore channel.
        fore_chan: ChannelAttrs4,
        /// Limits on the backchannel.
        back_chan: ChannelAttrs4,
    },
    /// `GET_DIR_DELEGATION`: the delegation, or that none is available.
    GetDirDelegation(GetDirDelegation4),
    /// GETDEVICEINFO: how to reach the device.
    GetDeviceInfo {
        /// The device's address.
        device_addr: DeviceAddr4,
        /// Notifications the server will send about the device.
        notification: Vec<u32>,
    },
    /// GETDEVICEINFO failed with `NFS4ERR_TOOSMALL`: the `maxcount` that
    /// would have been enough.
    DeviceInfoTooSmall {
        /// Bytes the reply needs.
        mincount: u32,
    },
    /// GETDEVICELIST: one page of device IDs.
    GetDeviceList {
        /// Where the next page resumes.
        cookie: u64,
        /// The verifier to send with the next page's request.
        cookieverf: Verifier4,
        /// The device IDs.
        deviceid_list: Vec<DeviceId4>,
        /// True when this is the last page.
        eof: bool,
    },
    /// LAYOUTCOMMIT: the file's size, if the commit changed it.
    Layoutcommit {
        /// The new size.
        new_size: Option<u64>,
    },
    /// LAYOUTGET: the layout.
    Layoutget {
        /// The layout must be returned when the file is closed.
        return_on_close: bool,
        /// The layout stateid.
        stateid: Stateid4,
        /// The layout's segments.
        layouts: Vec<Layout4>,
    },
    /// LAYOUTGET failed with `NFS4ERR_LAYOUTTRYLATER`.
    LayoutTryLater {
        /// Whether the server will call back when a layout is available.
        will_signal_layout_avail: bool,
    },
    /// LAYOUTRETURN: the layout stateid, if any layout remains.
    Layoutreturn {
        /// The updated stateid; `None` when nothing is left of the layout.
        stateid: Option<Stateid4>,
    },
    /// SEQUENCE: the slot's state after this request.
    Sequence {
        /// The session.
        sessionid: SessionId4,
        /// The sequence number, echoed.
        sequenceid: u32,
        /// The slot, echoed.
        slotid: u32,
        /// The highest slot the server will accept a request on.
        highest_slotid: u32,
        /// The highest slot the server would like the client to use.
        target_highest_slotid: u32,
        /// `SEQ4_STATUS_*` bits.
        status_flags: u32,
    },
    /// `SET_SSV`: the server's proof that it applied the change.
    SetSsv {
        /// HMAC of the SEQUENCE result under the new SSV.
        digest: Vec<u8>,
    },
    /// `TEST_STATEID`: one status per stateid, in order.
    TestStateid {
        /// `NFS4_OK` (0) for a valid stateid, the error it would get
        /// otherwise.
        status_codes: Vec<u32>,
    },
    /// `WANT_DELEGATION`: the delegation, or why none was granted.
    WantDelegation(OpenDelegation4),

    // --- NFSv4.2 ---
    /// COPY: what was copied and how.
    CopyRes {
        /// Bytes written, and the stateid of a copy still running.
        response: WriteResponse4,
        /// How the copy was carried out.
        requirements: CopyRequirements4,
    },
    /// COPY failed with `NFS4ERR_OFFLOAD_NO_REQS`: what the server can do
    /// instead.
    CopyRequirements(CopyRequirements4),
    /// `COPY_NOTIFY`: what the destination server needs to read the source.
    CopyNotify {
        /// How long the source will keep the copy state.
        lease_time: NfsTime4,
        /// The stateid the destination presents to the source.
        stateid: Stateid4,
        /// Addresses the destination may read the source at.
        source_server: Vec<Netloc4>,
    },
    /// `IO_ADVISE`: the hints the server will act on.
    IoAdvise {
        /// `IO_ADVISE4_*` bit numbers set.
        hints: Vec<u32>,
    },
    /// `OFFLOAD_STATUS`: how far a background copy has got.
    OffloadStatus {
        /// Bytes copied so far.
        count: u64,
        /// The copy's final status, once it has one.
        complete: Option<u32>,
    },
    /// `READ_PLUS`: the data and holes of the range.
    ReadPlus {
        /// True when the read reached the end of the file.
        eof: bool,
        /// The segments, in file order.
        contents: Vec<ReadPlusContent>,
    },
    /// SEEK: where the next data or hole starts.
    SeekRes {
        /// True when there is none before the end of the file.
        eof: bool,
        /// Its offset.
        offset: u64,
    },
    /// `WRITE_SAME`: what was written.
    WriteSameRes {
        /// Bytes written, and the stateid of a write still running.
        response: WriteResponse4,
    },

    // --- Extended attributes ---
    /// GETXATTR: the attribute's value.
    Getxattr(Vec<u8>),
    /// LISTXATTRS: one page of names.
    Listxattrs {
        /// Where the next page resumes.
        cookie: u64,
        /// The names, without namespace prefixes, as bytes (`xattrkey4` is
        /// a `component4`, RFC 8276 sec. 8.1).
        names: Vec<Vec<u8>>,
        /// True when this is the last page.
        eof: bool,
    },
}

/// One operation's result in a COMPOUND reply (`nfs_resop4`).
#[derive(Debug, Clone)]
pub struct ResOp {
    /// The operation number.
    pub op_code: u32,
    /// Its status; 0 is `NFS4_OK`.
    pub status: u32,
    /// What it returned.
    pub data: ResOpData,
}

impl ResOp {
    /// The status as a named code.
    #[must_use]
    pub const fn nfs_status(&self) -> Nfs4Status {
        Nfs4Status::from_u32(self.status)
    }
}

/// A COMPOUND reply (`COMPOUND4res`, RFC 7530 sec. 15.2).
#[derive(Debug, Clone)]
pub struct CompoundRes {
    /// The status of the last operation that ran: 0 when all succeeded.
    pub status: u32,
    /// The request's tag, echoed.
    pub tag: String,
    /// One result per operation that ran. The last is the one that failed,
    /// when one did.
    pub results: Vec<ResOp>,
}

impl CompoundRes {
    /// The status as a named code.
    #[must_use]
    pub const fn nfs_status(&self) -> Nfs4Status {
        Nfs4Status::from_u32(self.status)
    }

    /// Whether the seqid-bearing op at `op_index` advanced its state-owner's
    /// sequence on the server (RFC 7530 sec. 9.1.7).
    ///
    /// False when the op never ran -- an earlier op in the COMPOUND failed,
    /// so the server stopped before reaching it -- and when it returned one
    /// of the errors that leave the sequence unchanged
    /// ([`Nfs4Status::leaves_seqid_unchanged`]). A client that advanced its
    /// own counter in either case would be one ahead, and every later
    /// request for that owner would be refused with `NFS4ERR_BAD_SEQID`.
    #[must_use]
    pub fn seqid_consumed(&self, op_index: usize) -> bool {
        self.results.get(op_index).is_some_and(|op| !Nfs4Status::from_u32(op.status).leaves_seqid_unchanged())
    }
}

impl Unpack for CompoundRes {
    fn unpack(input: &mut impl Read) -> onc_xdr::Result<(Self, usize)> {
        let mut d = Dec::new(input);
        let status = d.u32()?;
        let tag = d.string()?;
        let count = d.u32()? as usize;
        let mut results = onc_xdr::vec_with_capacity::<ResOp>(count);
        for _ in 0..count {
            let op_code = d.u32()?;
            let op_status = d.u32()?;
            let decoded = if op_status == 0 { decode_ok(op_code, &mut d) } else { decode_failed(op_code, op_status, &mut d) };
            let Ok(data) = decoded else {
                // An operation this decoder cannot follow leaves the rest
                // of the reply unreadable. Keep what decoded and stop: the
                // bytes left over tell the RPC layer the reply was not
                // fully understood.
                results.push(ResOp { op_code, status: op_status, data: ResOpData::None });
                break;
            };
            results.push(ResOp { op_code, status: op_status, data });
            // The server stops at the first failure, so nothing follows it.
            if op_status != 0 {
                break;
            }
        }
        Ok((Self { status, tag, results }, d.consumed()))
    }
}

fn decode_fattr<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Fattr4Decoded> {
    let fattr: Fattr4 = d.get()?;
    Ok(Fattr4Decoded::from_fattr(&fattr))
}

/// The body of an operation that returned `NFS4_OK`.
pub(crate) fn decode_ok<R: Read>(op_code: u32, d: &mut Dec<'_, R>) -> onc_xdr::Result<ResOpData> {
    Ok(match op_code {
        // Status only.
        OP_DELEGPURGE
        | OP_DELEGRETURN
        | OP_LOCKT
        | OP_LOOKUP
        | OP_LOOKUPP
        | OP_NVERIFY
        | OP_OPENATTR
        | OP_PUTFH
        | OP_PUTPUBFH
        | OP_PUTROOTFH
        | OP_RENEW
        | OP_RESTOREFH
        | OP_SAVEFH
        | OP_SETCLIENTID_CONFIRM
        | OP_VERIFY
        | OP_RELEASE_LOCKOWNER
        | OP_ILLEGAL
        | OP_BACKCHANNEL_CTL
        | OP_DESTROY_SESSION
        | OP_FREE_STATEID
        | OP_DESTROY_CLIENTID
        | OP_RECLAIM_COMPLETE
        | OP_ALLOCATE
        | OP_DEALLOCATE
        | OP_LAYOUTERROR
        | OP_LAYOUTSTATS
        | OP_OFFLOAD_CANCEL
        | OP_CLONE
        | OP_LAYOUT_WCC => ResOpData::None,

        // --- NFSv4.0 ---
        OP_ACCESS => ResOpData::Access { supported: d.u32()?, access: d.u32()? },
        OP_CLOSE | OP_LOCK | OP_LOCKU | OP_OPEN_CONFIRM | OP_OPEN_DOWNGRADE => ResOpData::Stateid(d.stateid()?),
        OP_COMMIT => ResOpData::CommitVerf(d.fixed()?),
        OP_CREATE => ResOpData::Create { cinfo: d.get()?, attrset: d.bitmap()? },
        OP_GETATTR => ResOpData::Getattr(Box::new(decode_fattr(d)?)),
        OP_GETFH => ResOpData::Fh(d.opaque()?),
        OP_LINK | OP_REMOVE | OP_SETXATTR | OP_REMOVEXATTR => ResOpData::ChangeInfo(d.get()?),
        OP_OPEN => ResOpData::Open { stateid: d.stateid()?, cinfo: d.get()?, rflags: d.u32()?, attrset: d.bitmap()?, delegation: d.dec()? },
        OP_READ => ResOpData::Read { eof: d.bool()?, data: d.opaque()? },
        OP_READDIR => {
            let cookieverf = d.fixed()?;
            // dirlist4: a chain of optional entries, then eof.
            let mut entries = Vec::new();
            while d.bool()? {
                let cookie = d.u64()?;
                // component4: kept as the bytes sent, never decoded as text.
                let name = d.opaque()?;
                let attrs = decode_fattr(d)?;
                entries.push(DirEntry4 { cookie, name, attrs: (!attrs.is_empty()).then_some(attrs) });
            }
            ResOpData::Readdir { cookieverf, entries, eof: d.bool()? }
        },
        OP_READLINK => ResOpData::Readlink(d.opaque()?),
        OP_RENAME => ResOpData::RenameInfo { source: d.get()?, target: d.get()? },
        OP_SECINFO | OP_SECINFO_NO_NAME => ResOpData::SecFlavors(d.list(|d| {
            let flavor = d.u32()?;
            // RPCSEC_GSS (flavor 6) carries rpcsec_gss_info; every other
            // flavor's arm is void.
            if flavor == RPCSEC_GSS { Ok(SecInfoEntry { flavor, gss_oid: Some(d.opaque()?), gss_qop: Some(d.u32()?), gss_service: Some(d.u32()?) }) } else { Ok(SecInfoEntry { flavor, gss_oid: None, gss_qop: None, gss_service: None }) }
        })?),
        OP_SETATTR => ResOpData::Bitmap(d.bitmap()?),
        OP_SETCLIENTID => ResOpData::Setclientid { clientid: d.u64()?, confirm_verifier: d.fixed()? },
        OP_WRITE => ResOpData::WriteRes { count: d.u32()?, committed: StableHow4::from_u32(d.u32()?), writeverf: d.fixed()? },

        // --- NFSv4.1 ---
        OP_BIND_CONN_TO_SESSION => ResOpData::BindConnToSession { sessionid: d.fixed()?, dir: ChannelDirFromServer4::from_u32(d.u32()?), use_rdma: d.bool()? },
        OP_EXCHANGE_ID => {
            let clientid = d.u64()?;
            let sequenceid = d.u32()?;
            let flags = d.u32()?;
            let state_protect = d.dec()?;
            let server_owner = d.dec()?;
            let server_scope = d.opaque()?;
            // eir_server_impl_id<1>: a counted array of at most one.
            let impl_id = d.at_most_one(Dec::dec)?;
            ResOpData::ExchangeId { clientid, sequenceid, flags, state_protect, server_owner, server_scope, impl_id }
        },
        OP_CREATE_SESSION => ResOpData::CreateSession { sessionid: d.fixed()?, sequence: d.u32()?, flags: d.u32()?, fore_chan: d.dec()?, back_chan: d.dec()? },
        OP_GET_DIR_DELEGATION => ResOpData::GetDirDelegation(d.dec()?),
        OP_GETDEVICEINFO => ResOpData::GetDeviceInfo { device_addr: d.dec()?, notification: d.bitmap()? },
        OP_GETDEVICELIST => ResOpData::GetDeviceList { cookie: d.u64()?, cookieverf: d.fixed()?, deviceid_list: d.list(Dec::fixed)?, eof: d.bool()? },
        // newsize4 and layoutreturn_stateid are unions on a bool: the wire
        // form of optional data.
        OP_LAYOUTCOMMIT => ResOpData::Layoutcommit { new_size: d.option(Dec::u64)? },
        OP_LAYOUTGET => ResOpData::Layoutget { return_on_close: d.bool()?, stateid: d.stateid()?, layouts: d.dec_list()? },
        OP_LAYOUTRETURN => ResOpData::Layoutreturn { stateid: d.option(Dec::stateid)? },
        OP_SEQUENCE => ResOpData::Sequence { sessionid: d.fixed()?, sequenceid: d.u32()?, slotid: d.u32()?, highest_slotid: d.u32()?, target_highest_slotid: d.u32()?, status_flags: d.u32()? },
        OP_SET_SSV => ResOpData::SetSsv { digest: d.opaque()? },
        OP_TEST_STATEID => ResOpData::TestStateid { status_codes: d.list(Dec::u32)? },
        OP_WANT_DELEGATION => ResOpData::WantDelegation(d.dec()?),

        // --- NFSv4.2 ---
        OP_COPY => ResOpData::CopyRes { response: d.dec()?, requirements: d.dec()? },
        OP_COPY_NOTIFY => ResOpData::CopyNotify { lease_time: d.dec()?, stateid: d.stateid()?, source_server: d.dec_list()? },
        OP_IO_ADVISE => ResOpData::IoAdvise { hints: d.bitmap()? },
        // osr_complete<1>: a counted array of at most one status.
        OP_OFFLOAD_STATUS => ResOpData::OffloadStatus { count: d.u64()?, complete: d.at_most_one(Dec::u32)? },
        OP_READ_PLUS => ResOpData::ReadPlus { eof: d.bool()?, contents: d.dec_list()? },
        OP_SEEK => ResOpData::SeekRes { eof: d.bool()?, offset: d.u64()? },
        OP_WRITE_SAME => ResOpData::WriteSameRes { response: d.dec()? },

        // --- Extended attributes ---
        OP_GETXATTR => ResOpData::Getxattr(d.opaque()?),
        OP_LISTXATTRS => ResOpData::Listxattrs { cookie: d.u64()?, names: d.list(Dec::opaque)?, eof: d.bool()? },

        other => return Err(onc_xdr::Error::InvalidEnumValue(other)),
    })
}

/// The body of an operation that failed with `status`.
///
/// Most failures carry nothing. The ones matched here do, and leaving their
/// bodies unread would leave bytes in the reply that the RPC layer reports
/// as a malformed message -- hiding the NFS status that explains the
/// failure.
fn decode_failed<R: Read>(op_code: u32, status: u32, d: &mut Dec<'_, R>) -> onc_xdr::Result<ResOpData> {
    let status = Nfs4Status::from_u32(status);
    Ok(match (op_code, status) {
        // SETATTR4res is a struct, not a union: attrsset follows any status.
        (OP_SETATTR, _) => ResOpData::Bitmap(d.bitmap()?),
        (OP_LOCK | OP_LOCKT, Nfs4Status::Denied) => ResOpData::LockDenied(d.dec()?),
        (OP_SETCLIENTID, Nfs4Status::ClidInuse) => ResOpData::ClientIdInUse(d.dec()?),
        (OP_GETDEVICEINFO, Nfs4Status::TooSmall) => ResOpData::DeviceInfoTooSmall { mincount: d.u32()? },
        (OP_LAYOUTGET, Nfs4Status::LayoutTryLater) => ResOpData::LayoutTryLater { will_signal_layout_avail: d.bool()? },
        (OP_COPY, Nfs4Status::OffloadNoReqs) => ResOpData::CopyRequirements(d.dec()?),
        _ => ResOpData::None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A COMPOUND reply holding the given (opcode, status, body) results.
    fn reply(ops: &[(u32, u32, &[u8])]) -> Vec<u8> {
        let status = ops.last().map_or(0, |&(_, st, _)| st);
        let mut wire = status.to_be_bytes().to_vec();
        wire.extend_from_slice(&0u32.to_be_bytes());
        wire.extend_from_slice(&u32::try_from(ops.len()).unwrap().to_be_bytes());
        for &(op, st, body) in ops {
            wire.extend_from_slice(&op.to_be_bytes());
            wire.extend_from_slice(&st.to_be_bytes());
            wire.extend_from_slice(body);
        }
        wire
    }

    fn decode(wire: &[u8]) -> (CompoundRes, usize) {
        CompoundRes::unpack(&mut &wire[..]).unwrap()
    }

    /// A refused SETATTR still carries its bitmap. Leaving it unread made the
    /// RPC layer report a malformed reply instead of the NFS status.
    #[test]
    fn failed_setattr_consumes_its_bitmap() {
        let body = [0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2];
        let wire = reply(&[(OP_PUTFH, 0, &[]), (OP_SETATTR, 13, &body)]);
        let (res, n) = decode(&wire);
        assert_eq!(n, wire.len(), "every byte of the reply is accounted for");
        assert_eq!(res.nfs_status(), Nfs4Status::Acces);
        assert!(matches!(&res.results[1].data, ResOpData::Bitmap(w) if w == &[0, 2]));
    }

    #[test]
    fn denied_lock_reports_the_conflicting_lock() {
        let mut body = Vec::new();
        body.extend_from_slice(&100u64.to_be_bytes()); // offset
        body.extend_from_slice(&50u64.to_be_bytes()); // length
        body.extend_from_slice(&2u32.to_be_bytes()); // WRITE_LT
        body.extend_from_slice(&7u64.to_be_bytes()); // owner.clientid
        body.extend_from_slice(&[0, 0, 0, 2, b'o', b'w', 0, 0]); // owner.owner
        for op in [OP_LOCK, OP_LOCKT] {
            let wire = reply(&[(op, 10010, &body)]);
            let (res, n) = decode(&wire);
            assert_eq!(n, wire.len());
            let ResOpData::LockDenied(denied) = &res.results[0].data else { panic!("expected the conflicting lock, got {:?}", res.results[0].data) };
            assert_eq!((denied.offset, denied.length), (100, 50));
            assert_eq!(denied.owner.clientid, 7);
            assert_eq!(denied.owner.owner, b"ow");
        }
    }

    #[test]
    fn a_failure_without_a_body_ends_the_reply() {
        let wire = reply(&[(OP_PUTFH, 0, &[]), (OP_LOOKUP, 2, &[])]);
        let (res, n) = decode(&wire);
        assert_eq!(n, wire.len());
        assert_eq!(res.results.len(), 2);
        assert_eq!(res.results[1].nfs_status(), Nfs4Status::NoEnt);
    }

    #[test]
    fn an_unknown_operation_stops_decoding_and_leaves_bytes_unread() {
        let wire = reply(&[(9999, 0, &[1, 2, 3, 4])]);
        let (res, n) = decode(&wire);
        assert!(n < wire.len(), "the RPC layer must see that the reply was not fully understood");
        assert_eq!(res.results.len(), 1);
    }

    #[test]
    fn readdir_walks_the_entry_chain() {
        let mut body = vec![9; 8]; // cookieverf
        // The second name is not UTF-8: it must come back as its two bytes.
        for (cookie, name) in [(1u64, b"aa"), (2, b"\xe9\xff")] {
            body.extend_from_slice(&1u32.to_be_bytes()); // an entry follows
            body.extend_from_slice(&cookie.to_be_bytes());
            body.extend_from_slice(&[0, 0, 0, 2, name[0], name[1], 0, 0]);
            body.extend_from_slice(&[0; 8]); // empty fattr4
        }
        body.extend_from_slice(&0u32.to_be_bytes()); // no more entries
        body.extend_from_slice(&1u32.to_be_bytes()); // eof
        let wire = reply(&[(OP_READDIR, 0, &body)]);
        let (res, n) = decode(&wire);
        assert_eq!(n, wire.len());
        let ResOpData::Readdir { cookieverf, entries, eof } = &res.results[0].data else { panic!("readdir") };
        assert_eq!(cookieverf, &[9; 8]);
        assert!(*eof);
        assert_eq!(entries.iter().map(|e| (e.cookie, e.name.as_slice())).collect::<Vec<_>>(), [(1, &b"aa"[..]), (2, &b"\xe9\xff"[..])]);
        assert!(entries[0].attrs.is_none());
    }
}
