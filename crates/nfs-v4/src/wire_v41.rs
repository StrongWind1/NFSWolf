//! NFSv4.1 supporting types -- [RFC 8881].
//!
//! Types used by the v4.1 operations (ops 40-58). The operations themselves
//! are `ArgOp` / `ResOpData` variants in [`super::wire`]; this module holds
//! the structs, unions and constants those variants carry.
//!
//! [RFC 8881]: https://www.rfc-editor.org/rfc/rfc8881

use std::io::{Read, Write};

use crate::wire::{NfsTime4, OpenDelegationType4, Stateid4, Verifier4};
use crate::xdr::{Dec, Enc, XdrDecode, XdrEncode, impl_pack, impl_unpack};

// ---------------------------------------------------------------------------
// Sizes and identifiers
// ---------------------------------------------------------------------------

/// Session ID size in bytes (`NFS4_SESSIONID_SIZE`, RFC 8881 sec. 2.10.3.1).
pub const NFS41_SESSION_ID_SIZE: usize = 16;

/// RFC-named alias for [`NFS41_SESSION_ID_SIZE`] (`NFS4_SESSIONID_SIZE`,
/// RFC 8881 sec. 2.10.3.1).
pub const NFS4_SESSIONID_SIZE: usize = NFS41_SESSION_ID_SIZE;

/// pNFS device ID size in bytes (`NFS4_DEVICEID4_SIZE`, RFC 8881 sec. 3.3.14).
pub const NFS4_DEVICEID4_SIZE: usize = 16;

/// A session identifier (`sessionid4`, RFC 8881 sec. 3.2).
pub type SessionId4 = [u8; NFS41_SESSION_ID_SIZE];

/// A pNFS device identifier (`deviceid4`, RFC 8881 sec. 3.3.14).
pub type DeviceId4 = [u8; NFS4_DEVICEID4_SIZE];

// ---------------------------------------------------------------------------
// CREATE_SESSION flags (RFC 8881 sec. 18.36.3)
// ---------------------------------------------------------------------------

/// The session's reply cache survives a server restart.
pub const CREATE_SESSION4_FLAG_PERSIST: u32 = 0x0000_0001;
/// The connection that carries `CREATE_SESSION` also serves the backchannel.
pub const CREATE_SESSION4_FLAG_CONN_BACK_CHAN: u32 = 0x0000_0002;
/// The connection may be stepped up to RDMA.
pub const CREATE_SESSION4_FLAG_CONN_RDMA: u32 = 0x0000_0004;

// ---------------------------------------------------------------------------
// EXCHANGE_ID flags (RFC 8881 sec. 18.35.3)
// ---------------------------------------------------------------------------

/// The client supports referrals for file systems that have moved.
pub const EXCHGID4_FLAG_SUPP_MOVED_REFER: u32 = 0x0000_0001;
/// The client supports migration of file systems.
pub const EXCHGID4_FLAG_SUPP_MOVED_MIGR: u32 = 0x0000_0002;
/// The client supports fencing operations (RFC 7862 sec. 14.1).
pub const EXCHGID4_FLAG_SUPP_FENCE_OPS: u32 = 0x0000_0004;
/// Stateids are bound to the principal that created them.
pub const EXCHGID4_FLAG_BIND_PRINC_STATEID: u32 = 0x0000_0100;
/// The client (or server) is not using pNFS.
pub const EXCHGID4_FLAG_USE_NON_PNFS: u32 = 0x0001_0000;
/// The server is a pNFS metadata server, or the client wants one.
pub const EXCHGID4_FLAG_USE_PNFS_MDS: u32 = 0x0002_0000;
/// The server is a pNFS data server, or the client wants one.
pub const EXCHGID4_FLAG_USE_PNFS_DS: u32 = 0x0004_0000;
/// The three pNFS role bits.
pub const EXCHGID4_FLAG_MASK_PNFS: u32 = 0x0007_0000;
/// The client is updating a confirmed client ID record (arguments only).
pub const EXCHGID4_FLAG_UPD_CONFIRMED_REC_A: u32 = 0x4000_0000;
/// The client ID is already confirmed (results only).
pub const EXCHGID4_FLAG_CONFIRMED_R: u32 = 0x8000_0000;
/// Mask of `EXCHGID4_FLAG_*` bits legal in `EXCHANGE_ID` arguments
/// (`eia_flags`, RFC 8881 sec. 18.35.3, RFC 7862 sec. 14.1).
pub const EXCHGID4_FLAG_MASK_A: u32 = EXCHGID4_FLAG_SUPP_MOVED_REFER | EXCHGID4_FLAG_SUPP_MOVED_MIGR | EXCHGID4_FLAG_SUPP_FENCE_OPS | EXCHGID4_FLAG_BIND_PRINC_STATEID | EXCHGID4_FLAG_MASK_PNFS | EXCHGID4_FLAG_UPD_CONFIRMED_REC_A;
/// Mask of `EXCHGID4_FLAG_*` bits legal in `EXCHANGE_ID` replies
/// (`eir_flags`, RFC 8881 sec. 18.35.3, RFC 7862 sec. 14.1).
pub const EXCHGID4_FLAG_MASK_R: u32 = EXCHGID4_FLAG_SUPP_MOVED_REFER | EXCHGID4_FLAG_SUPP_MOVED_MIGR | EXCHGID4_FLAG_SUPP_FENCE_OPS | EXCHGID4_FLAG_BIND_PRINC_STATEID | EXCHGID4_FLAG_MASK_PNFS | EXCHGID4_FLAG_CONFIRMED_R;

// ---------------------------------------------------------------------------
// SEQUENCE status flags (RFC 8881 sec. 18.46.3)
// ---------------------------------------------------------------------------

/// No backchannel is usable for the client ID.
pub const SEQ4_STATUS_CB_PATH_DOWN: u32 = 0x0000_0001;
/// A GSS context used by the backchannel is about to expire.
pub const SEQ4_STATUS_CB_GSS_CONTEXTS_EXPIRING: u32 = 0x0000_0002;
/// Every GSS context for the backchannel has expired.
pub const SEQ4_STATUS_CB_GSS_CONTEXTS_EXPIRED: u32 = 0x0000_0004;
/// The lease expired and all state was revoked.
pub const SEQ4_STATUS_EXPIRED_ALL_STATE_REVOKED: u32 = 0x0000_0008;
/// The lease expired and some state was revoked.
pub const SEQ4_STATUS_EXPIRED_SOME_STATE_REVOKED: u32 = 0x0000_0010;
/// An administrator revoked some state.
pub const SEQ4_STATUS_ADMIN_STATE_REVOKED: u32 = 0x0000_0020;
/// A delegation or layout was revoked after the client did not return it.
pub const SEQ4_STATUS_RECALLABLE_STATE_REVOKED: u32 = 0x0000_0040;
/// A file system the lease covers has moved to another server.
pub const SEQ4_STATUS_LEASE_MOVED: u32 = 0x0000_0080;
/// The server restarted; the client must reclaim its state.
pub const SEQ4_STATUS_RESTART_RECLAIM_NEEDED: u32 = 0x0000_0100;
/// No backchannel is usable for this session.
pub const SEQ4_STATUS_CB_PATH_DOWN_SESSION: u32 = 0x0000_0200;
/// The server saw a fault on the backchannel.
pub const SEQ4_STATUS_BACKCHANNEL_FAULT: u32 = 0x0000_0400;
/// A device ID mapping changed.
pub const SEQ4_STATUS_DEVID_CHANGED: u32 = 0x0000_0800;
/// A device ID mapping was deleted.
pub const SEQ4_STATUS_DEVID_DELETED: u32 = 0x0000_1000;

/// Decoded view of the `SEQ4_STATUS_*` flags returned by `SEQUENCE`
/// (RFC 8881 sec. 18.46.3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct SeqStatusFlags(pub u32);

impl SeqStatusFlags {
    /// Raw flag bits.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// True when no status bits are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// True when any backchannel path is down (`CB_PATH_DOWN` or
    /// `CB_PATH_DOWN_SESSION`).
    #[must_use]
    pub const fn has_cb_path_down(self) -> bool {
        self.0 & (SEQ4_STATUS_CB_PATH_DOWN | SEQ4_STATUS_CB_PATH_DOWN_SESSION) != 0
    }

    /// True when any state was revoked (`EXPIRED_ALL`, `EXPIRED_SOME`,
    /// `ADMIN_STATE_REVOKED`, or `RECALLABLE_STATE_REVOKED`).
    #[must_use]
    pub const fn has_state_revoked(self) -> bool {
        self.0 & (SEQ4_STATUS_EXPIRED_ALL_STATE_REVOKED | SEQ4_STATUS_EXPIRED_SOME_STATE_REVOKED | SEQ4_STATUS_ADMIN_STATE_REVOKED | SEQ4_STATUS_RECALLABLE_STATE_REVOKED) != 0
    }

    /// True when the server restarted and state must be reclaimed
    /// (`SEQ4_STATUS_RESTART_RECLAIM_NEEDED`).
    #[must_use]
    pub const fn needs_reclaim(self) -> bool {
        self.0 & SEQ4_STATUS_RESTART_RECLAIM_NEEDED != 0
    }

    /// True when a file system covered by the lease moved
    /// (`SEQ4_STATUS_LEASE_MOVED`).
    #[must_use]
    pub const fn has_lease_moved(self) -> bool {
        self.0 & SEQ4_STATUS_LEASE_MOVED != 0
    }

    /// True when the server detected an unrecoverable backchannel fault
    /// (`SEQ4_STATUS_BACKCHANNEL_FAULT`); the client should drain in-flight
    /// operations and destroy the session (RFC 8881 sec. 18.46.3).
    #[must_use]
    pub const fn has_backchannel_fault(self) -> bool {
        self.0 & SEQ4_STATUS_BACKCHANNEL_FAULT != 0
    }

    /// True when a pNFS device mapping changed or was deleted
    /// (`SEQ4_STATUS_DEVID_CHANGED` or `SEQ4_STATUS_DEVID_DELETED`).
    #[must_use]
    pub const fn has_devid_change(self) -> bool {
        self.0 & (SEQ4_STATUS_DEVID_CHANGED | SEQ4_STATUS_DEVID_DELETED) != 0
    }
}

// ---------------------------------------------------------------------------
// SECINFO_NO_NAME styles (RFC 8881 sec. 18.45.1)
// ---------------------------------------------------------------------------

/// Report the security tuples of the current filehandle.
pub const SECINFO_STYLE4_CURRENT_FH: u32 = 0;
/// Report the security tuples of the current filehandle's parent.
pub const SECINFO_STYLE4_PARENT: u32 = 1;

/// Style argument for `SECINFO_NO_NAME` (`secinfo_style4`, RFC 8881 sec. 18.45.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SecinfoStyle4 {
    /// Security flavors of the current filehandle (`SECINFO_STYLE4_CURRENT_FH`, 0).
    CurrentFh,
    /// Security flavors of the current filehandle's parent (`SECINFO_STYLE4_PARENT`, 1).
    Parent,
    /// Unrecognized wire value.
    Other(u32),
}

impl SecinfoStyle4 {
    /// Decode the wire value.
    #[must_use]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            SECINFO_STYLE4_CURRENT_FH => Self::CurrentFh,
            SECINFO_STYLE4_PARENT => Self::Parent,
            other => Self::Other(other),
        }
    }

    /// The wire value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::CurrentFh => SECINFO_STYLE4_CURRENT_FH,
            Self::Parent => SECINFO_STYLE4_PARENT,
            Self::Other(v) => v,
        }
    }
}

// ---------------------------------------------------------------------------
// Delegation wants in OPEN's share_access and in WANT_DELEGATION
// (RFC 8881 sec. 18.16.1, RFC 9754 sec. 4)
// ---------------------------------------------------------------------------

/// The bits of `share_access` that carry a delegation want.
pub const OPEN4_SHARE_ACCESS_WANT_DELEG_MASK: u32 = 0xFF00;
/// No preference: the server decides.
pub const OPEN4_SHARE_ACCESS_WANT_NO_PREFERENCE: u32 = 0x0000;
/// The client wants a read delegation.
pub const OPEN4_SHARE_ACCESS_WANT_READ_DELEG: u32 = 0x0100;
/// The client wants a write delegation.
pub const OPEN4_SHARE_ACCESS_WANT_WRITE_DELEG: u32 = 0x0200;
/// The client wants a delegation of either kind.
pub const OPEN4_SHARE_ACCESS_WANT_ANY_DELEG: u32 = 0x0300;
/// The client wants no delegation.
pub const OPEN4_SHARE_ACCESS_WANT_NO_DELEG: u32 = 0x0400;
/// The client cancels an earlier want.
pub const OPEN4_SHARE_ACCESS_WANT_CANCEL: u32 = 0x0500;
/// Signal by callback when resources allow the delegation.
pub const OPEN4_SHARE_ACCESS_WANT_SIGNAL_DELEG_WHEN_RESRC_AVAIL: u32 = 0x1_0000;
/// Push the delegation by callback once the file is uncontended.
pub const OPEN4_SHARE_ACCESS_WANT_PUSH_DELEG_WHEN_UNCONTENDED: u32 = 0x2_0000;
/// The client will keep the file's timestamps while it holds the
/// delegation (RFC 9754 sec. 5).
pub const OPEN4_SHARE_ACCESS_WANT_DELEG_TIMESTAMPS: u32 = 0x10_0000;
/// Return either an open stateid or a delegation, not both
/// (RFC 9754 sec. 4).
pub const OPEN4_SHARE_ACCESS_WANT_OPEN_XOR_DELEGATION: u32 = 0x20_0000;

// ---------------------------------------------------------------------------
// CB_RECALL_ANY type mask bits (RFC 8881 sec. 20.6.1, RFC 5664 sec. 11.1, RFC 8435 sec. 13.1)
// ---------------------------------------------------------------------------

/// Read delegations.
pub const RCA4_TYPE_MASK_RDATA_DLG: u32 = 0;
/// Write delegations.
pub const RCA4_TYPE_MASK_WDATA_DLG: u32 = 1;
/// Directory delegations.
pub const RCA4_TYPE_MASK_DIR_DLG: u32 = 2;
/// File layouts.
pub const RCA4_TYPE_MASK_FILE_LAYOUT: u32 = 3;
/// Block layouts (also used by SCSI layouts per RFC 8154 sec. 2.6).
pub const RCA4_TYPE_MASK_BLK_LAYOUT: u32 = 4;
/// First bit for object layouts.
pub const RCA4_TYPE_MASK_OBJ_LAYOUT_MIN: u32 = 8;
/// Object layouts held for reading (`PNFS_OSD_RCA4_TYPE_MASK_READ`, RFC 5664 sec. 11.1).
pub const PNFS_OSD_RCA4_TYPE_MASK_READ: u32 = 8;
/// Last bit for object layouts.
pub const RCA4_TYPE_MASK_OBJ_LAYOUT_MAX: u32 = 9;
/// Object layouts held for reading and writing (`PNFS_OSD_RCA4_TYPE_MASK_RW`, RFC 5664 sec. 11.1).
pub const PNFS_OSD_RCA4_TYPE_MASK_RW: u32 = 9;
/// First bit for other layout types.
pub const RCA4_TYPE_MASK_OTHER_LAYOUT_MIN: u32 = 12;
/// Last bit for other layout types.
pub const RCA4_TYPE_MASK_OTHER_LAYOUT_MAX: u32 = 15;
/// First bit for flexible-file layouts (`RCA4_TYPE_MASK_FF_LAYOUT_MIN`, RFC 8435 sec. 13.1).
pub const RCA4_TYPE_MASK_FF_LAYOUT_MIN: u32 = 16;
/// Flexible-file layouts held for reading (`PNFS_FF_RCA4_TYPE_MASK_READ`, RFC 8435 sec. 13.1).
pub const PNFS_FF_RCA4_TYPE_MASK_READ: u32 = 16;
/// Last bit for flexible-file layouts (`RCA4_TYPE_MASK_FF_LAYOUT_MAX`, RFC 8435 sec. 13.1).
pub const RCA4_TYPE_MASK_FF_LAYOUT_MAX: u32 = 17;
/// Flexible-file layouts held for writing (`PNFS_FF_RCA4_TYPE_MASK_RW`, RFC 8435 sec. 13.1).
pub const PNFS_FF_RCA4_TYPE_MASK_RW: u32 = 17;

// ---------------------------------------------------------------------------
// LAYOUTRETURN / CB_LAYOUTRECALL discriminants (RFC 8881 sec. 18.44.1, 20.3.1)
// ---------------------------------------------------------------------------

/// Return or recall part of a single file's layout (`LAYOUT4_RET_REC_FILE`, 1).
pub const LAYOUT4_RET_REC_FILE: u32 = 1;
/// Return or recall every layout on a file system (`LAYOUT4_RET_REC_FSID`, 2).
pub const LAYOUT4_RET_REC_FSID: u32 = 2;
/// Return or recall every layout held (`LAYOUT4_RET_REC_ALL`, 3).
pub const LAYOUT4_RET_REC_ALL: u32 = 3;

// ---------------------------------------------------------------------------
// Connection direction (RFC 8881 sec. 18.34)
// ---------------------------------------------------------------------------

/// The channels a client asks a connection to serve
/// (`channel_dir_from_client4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChannelDirFromClient4 {
    /// The fore channel only (`CDFC4_FORE`, 1).
    Fore,
    /// The backchannel only (`CDFC4_BACK`, 2).
    Back,
    /// Both, or the fore channel if the server cannot do both
    /// (`CDFC4_FORE_OR_BOTH`, 3).
    ForeOrBoth,
    /// Both, or the backchannel if the server cannot do both
    /// (`CDFC4_BACK_OR_BOTH`, 7).
    BackOrBoth,
    /// A value the RFC does not define, sent as given.
    Other(u32),
}

impl ChannelDirFromClient4 {
    /// The wire value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::Fore => 1,
            Self::Back => 2,
            Self::ForeOrBoth => 3,
            Self::BackOrBoth => 7,
            Self::Other(v) => v,
        }
    }
}

/// The channels the server bound a connection to
/// (`channel_dir_from_server4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChannelDirFromServer4 {
    /// The fore channel (`CDFS4_FORE`, 1).
    Fore,
    /// The backchannel (`CDFS4_BACK`, 2).
    Back,
    /// Both channels (`CDFS4_BOTH`, 3).
    Both,
    /// A value the RFC does not define.
    Other(u32),
}

impl ChannelDirFromServer4 {
    /// Decode the wire value.
    #[must_use]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::Fore,
            2 => Self::Back,
            3 => Self::Both,
            other => Self::Other(other),
        }
    }

    /// The wire value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::Fore => 1,
            Self::Back => 2,
            Self::Both => 3,
            Self::Other(v) => v,
        }
    }

    /// Whether the connection carries callbacks.
    #[must_use]
    pub const fn has_backchannel(self) -> bool {
        matches!(self, Self::Back | Self::Both)
    }
}

// ---------------------------------------------------------------------------
// Channel attributes (RFC 8881 sec. 18.36.3)
// ---------------------------------------------------------------------------

/// The limits negotiated for one channel of a session (`channel_attrs4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelAttrs4 {
    /// Padding the sender leaves before the payload of a READ or WRITE.
    pub headerpadsize: u32,
    /// Largest request, in bytes, RPC header included.
    pub maxrequestsize: u32,
    /// Largest reply, in bytes, RPC header included.
    pub maxresponsesize: u32,
    /// Largest reply the replier will keep in its reply cache.
    pub maxresponsesize_cached: u32,
    /// Most operations in one COMPOUND.
    pub maxoperations: u32,
    /// Most requests outstanding at once: the size of the slot table.
    pub maxrequests: u32,
    /// RDMA inbound read queue depth; `None` when RDMA is not in use.
    pub rdma_ird: Option<u32>,
}

impl ChannelAttrs4 {
    /// Fore-channel limits to ask for: 1 MiB payloads with room for the
    /// headers, and a 64-slot table.
    #[must_use]
    pub const fn default_fore() -> Self {
        Self { headerpadsize: 0, maxrequestsize: 1_049_600, maxresponsesize: 1_049_600, maxresponsesize_cached: 8192, maxoperations: 16, maxrequests: 64, rdma_ird: None }
    }

    /// Backchannel limits to offer: callbacks are small and arrive one or two
    /// at a time.
    #[must_use]
    pub const fn default_back() -> Self {
        Self { headerpadsize: 0, maxrequestsize: 4096, maxresponsesize: 4096, maxresponsesize_cached: 4096, maxoperations: 2, maxrequests: 4, rdma_ird: None }
    }
}

impl XdrEncode for ChannelAttrs4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.headerpadsize);
        e.u32(self.maxrequestsize);
        e.u32(self.maxresponsesize);
        e.u32(self.maxresponsesize_cached);
        e.u32(self.maxoperations);
        e.u32(self.maxrequests);
        // ca_rdma_ird<1>: a counted array of at most one element.
        e.at_most_one(self.rdma_ird.as_ref(), |e, ird| e.u32(*ird));
    }
}

impl XdrDecode for ChannelAttrs4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        let headerpadsize = d.u32()?;
        let maxrequestsize = d.u32()?;
        let maxresponsesize = d.u32()?;
        let maxresponsesize_cached = d.u32()?;
        let maxoperations = d.u32()?;
        let maxrequests = d.u32()?;
        let rdma_ird = d.at_most_one(Dec::u32)?;
        Ok(Self { headerpadsize, maxrequestsize, maxresponsesize, maxresponsesize_cached, maxoperations, maxrequests, rdma_ird })
    }
}

impl_pack!(ChannelAttrs4);
impl_unpack!(ChannelAttrs4);

// ---------------------------------------------------------------------------
// State protection (RFC 8881 sec. 18.35)
// ---------------------------------------------------------------------------

/// How the client asks the server to protect its state
/// (`state_protect_how4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum StateProtectHow4 {
    /// Any principal may act on the client's state (`SP4_NONE`).
    None = 0,
    /// The machine credential that created the client ID (`SP4_MACH_CRED`).
    MachCred = 1,
    /// A shared secret, the SSV (`SP4_SSV`).
    Ssv = 2,
}

/// The operations state protection covers (`state_protect_ops4`): two
/// bitmaps indexed by operation number.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StateProtectOps4 {
    /// Operations that must be sent with the protected credential.
    pub must_enforce: Vec<u32>,
    /// Operations the server must also accept with the protected credential.
    pub must_allow: Vec<u32>,
}

impl StateProtectOps4 {
    /// Build from slices of operation numbers (`OP_*`).
    #[must_use]
    pub fn from_ops(must_enforce: &[u32], must_allow: &[u32]) -> Self {
        Self { must_enforce: crate::attr::bitmap_of(must_enforce), must_allow: crate::attr::bitmap_of(must_allow) }
    }

    /// True when `opcode` is in `must_enforce`.
    #[must_use]
    pub fn enforces(&self, opcode: u32) -> bool {
        crate::attr::bitmap_has(&self.must_enforce, opcode)
    }

    /// True when `opcode` is in `must_allow`.
    #[must_use]
    pub fn allows(&self, opcode: u32) -> bool {
        crate::attr::bitmap_has(&self.must_allow, opcode)
    }

    /// The operations RFC 8881 sec. 2.10.11.3 & sec. 18.35.3 recommend
    /// protecting under `SP4_MACH_CRED` or `SP4_SSV`.
    #[must_use]
    pub fn recommended() -> Self {
        use crate::ops::{OP_BACKCHANNEL_CTL, OP_BIND_CONN_TO_SESSION, OP_CREATE_SESSION, OP_DELEGPURGE, OP_DESTROY_CLIENTID, OP_DESTROY_SESSION, OP_EXCHANGE_ID, OP_FREE_STATEID, OP_RECLAIM_COMPLETE, OP_SET_SSV, OP_TEST_STATEID};
        Self::from_ops(&[OP_EXCHANGE_ID, OP_CREATE_SESSION, OP_DESTROY_SESSION, OP_BIND_CONN_TO_SESSION, OP_BACKCHANNEL_CTL, OP_DELEGPURGE, OP_DESTROY_CLIENTID, OP_RECLAIM_COMPLETE, OP_SET_SSV], &[OP_TEST_STATEID, OP_FREE_STATEID])
    }
}

impl XdrEncode for StateProtectOps4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.bitmap(&self.must_enforce);
        e.bitmap(&self.must_allow);
    }
}

impl XdrDecode for StateProtectOps4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { must_enforce: d.bitmap()?, must_allow: d.bitmap()? })
    }
}

/// What a client proposes for SSV protection (`ssv_sp_parms4`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SsvSpParms4 {
    /// Operations to protect.
    pub ops: StateProtectOps4,
    /// Hash algorithm OIDs, in order of preference.
    pub hash_algs: Vec<Vec<u8>>,
    /// Encryption algorithm OIDs, in order of preference.
    pub encr_algs: Vec<Vec<u8>>,
    /// How many SSV versions the server should remember.
    pub window: u32,
    /// How many RPCSEC_GSS handles the client wants.
    pub num_gss_handles: u32,
}

impl XdrEncode for SsvSpParms4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.enc(&self.ops);
        e.list(&self.hash_algs, |e, oid| {
            e.opaque(oid);
        });
        e.list(&self.encr_algs, |e, oid| {
            e.opaque(oid);
        });
        e.u32(self.window);
        e.u32(self.num_gss_handles);
    }
}

/// The state protection a client asks for in `EXCHANGE_ID`
/// (`state_protect4_a`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum StateProtect4A {
    /// No protection (`SP4_NONE`).
    #[default]
    None,
    /// Machine-credential protection of the listed operations.
    MachCred(StateProtectOps4),
    /// SSV protection with the proposed algorithms.
    Ssv(SsvSpParms4),
}

impl StateProtect4A {
    /// Which protection this asks for.
    #[must_use]
    pub const fn how(&self) -> StateProtectHow4 {
        match self {
            Self::None => StateProtectHow4::None,
            Self::MachCred(_) => StateProtectHow4::MachCred,
            Self::Ssv(_) => StateProtectHow4::Ssv,
        }
    }
}

impl XdrEncode for StateProtect4A {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.how() as u32);
        match self {
            Self::None => {},
            Self::MachCred(ops) => {
                e.enc(ops);
            },
            Self::Ssv(parms) => {
                e.enc(parms);
            },
        }
    }
}

/// What the server chose for SSV protection (`ssv_prot_info4`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SsvProtInfo4 {
    /// Operations the server will protect.
    pub ops: StateProtectOps4,
    /// Index into the client's hash algorithm list.
    pub hash_alg: u32,
    /// Index into the client's encryption algorithm list.
    pub encr_alg: u32,
    /// Length of the SSV, in bytes.
    pub ssv_len: u32,
    /// How many SSV versions the server remembers.
    pub window: u32,
    /// RPCSEC_GSS handles for the SSV mechanism.
    pub handles: Vec<Vec<u8>>,
}

/// The state protection the server granted (`state_protect4_r`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum StateProtect4R {
    /// No protection (`SP4_NONE`).
    #[default]
    None,
    /// Machine-credential protection of the listed operations.
    MachCred(StateProtectOps4),
    /// SSV protection with the chosen algorithms.
    Ssv(SsvProtInfo4),
}

impl XdrDecode for StateProtect4R {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        match d.u32()? {
            0 => Ok(Self::None),
            1 => Ok(Self::MachCred(d.dec()?)),
            2 => {
                let ops = d.dec()?;
                let hash_alg = d.u32()?;
                let encr_alg = d.u32()?;
                let ssv_len = d.u32()?;
                let window = d.u32()?;
                let handles = d.list(Dec::opaque)?;
                Ok(Self::Ssv(SsvProtInfo4 { ops, hash_alg, encr_alg, ssv_len, window, handles }))
            },
            other => Err(onc_xdr::Error::InvalidEnumValue(other)),
        }
    }
}

/// The server's identity for trunking decisions (`server_owner4`,
/// RFC 8881 sec. 2.10.4-2.10.5).
///
/// `server_owner4` values are comparable only when both replies carry the
/// same `eir_server_scope`. Within a scope, matching `(clientid, major_id)`
/// allows client ID trunking and matching `(clientid, major_id, minor_id)`
/// allows session trunking; see [`ExchangeIdReply::can_session_trunk_with`](crate::ExchangeIdReply::can_session_trunk_with).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerOwner4 {
    /// Distinguishes server instances that share a `major_id`.
    pub minor_id: u64,
    /// Identifies the server.
    pub major_id: Vec<u8>,
}

impl XdrDecode for ServerOwner4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { minor_id: d.u64()?, major_id: d.opaque()? })
    }
}

/// An implementation's name for itself (`nfs_impl_id4`, RFC 8881
/// sec. 18.35).
///
/// The server's copy names its vendor and build in the `EXCHANGE_ID` reply;
/// the client may send its own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NfsImplId4 {
    /// DNS domain of the implementor, such as `kernel.org`.
    pub domain: String,
    /// Product name and version.
    pub name: String,
    /// Build date.
    pub date: NfsTime4,
}

impl XdrEncode for NfsImplId4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.string(&self.domain);
        e.string(&self.name);
        e.enc(&self.date);
    }
}

impl XdrDecode for NfsImplId4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { domain: d.string()?, name: d.string()?, date: d.dec()? })
    }
}

impl_pack!(NfsImplId4);
impl_unpack!(NfsImplId4);

// ---------------------------------------------------------------------------
// Callback security (RFC 8881 sec. 18.36.3)
// ---------------------------------------------------------------------------

/// An AUTH_SYS credential body (`authsys_parms`, RFC 5531 Appendix A).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthSysParms {
    /// An arbitrary value the caller picks.
    pub stamp: u32,
    /// The caller's machine name.
    pub machinename: String,
    /// The caller's user ID.
    pub uid: u32,
    /// The caller's primary group ID.
    pub gid: u32,
    /// Up to 16 supplementary group IDs.
    pub gids: Vec<u32>,
}

/// RPCSEC_GSS handles for the backchannel (`gss_cb_handles4`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GssCbHandles4 {
    /// The GSS service: 1 none, 2 integrity, 3 privacy (RFC 2203 sec. 5.3.1).
    pub service: u32,
    /// The handle the server uses as initiator.
    pub handle_from_server: Vec<u8>,
    /// The handle the client uses as acceptor.
    pub handle_from_client: Vec<u8>,
}

/// One credential the server may use on the backchannel
/// (`callback_sec_parms4`).
///
/// The client lists what it will accept in `CREATE_SESSION` and
/// `BACKCHANNEL_CTL`; the server picks one and sends its callbacks with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallbackSecParms4 {
    /// AUTH_NONE (flavor 0).
    AuthNone,
    /// AUTH_SYS (flavor 1) with the credential the server is to present.
    AuthSys(AuthSysParms),
    /// RPCSEC_GSS (flavor 6) with the handles of an established context.
    RpcsecGss(GssCbHandles4),
}

impl XdrEncode for CallbackSecParms4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        match self {
            Self::AuthNone => {
                e.u32(0);
            },
            Self::AuthSys(p) => {
                e.u32(1);
                e.u32(p.stamp);
                e.string(&p.machinename);
                e.u32(p.uid);
                e.u32(p.gid);
                e.list(&p.gids, |e, g| {
                    e.u32(*g);
                });
            },
            Self::RpcsecGss(h) => {
                e.u32(6);
                e.u32(h.service);
                e.opaque(&h.handle_from_server);
                e.opaque(&h.handle_from_client);
            },
        }
    }
}

impl_pack!(CallbackSecParms4);

// ---------------------------------------------------------------------------
// pNFS layouts (RFC 8881 sec. 3.3 and sec. 12)
// ---------------------------------------------------------------------------

/// A pNFS layout type (`layouttype4`, RFC 8881 sec. 3.3.13).
///
/// The layout type decides how the opaque bodies of a layout, a device
/// address, a layout update and a layout hint are encoded; the
/// [`pnfs`](crate::pnfs) module decodes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LayoutType4 {
    /// NFSv4.1 files (`LAYOUT4_NFSV4_1_FILES`, 1; RFC 8881 sec. 13).
    NfsV41Files,
    /// OSD2 objects (`LAYOUT4_OSD2_OBJECTS`, 2; RFC 5664).
    Osd2Objects,
    /// Block volumes (`LAYOUT4_BLOCK_VOLUME`, 3; RFC 5663).
    BlockVolume,
    /// Flexible files (`LAYOUT4_FLEX_FILES`, 4; RFC 8435).
    FlexFiles,
    /// SCSI volumes (`LAYOUT4_SCSI`, 5; RFC 8154).
    Scsi,
    /// A layout type this crate does not name.
    Unknown(u32),
}

impl LayoutType4 {
    /// Decode the wire value.
    #[must_use]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::NfsV41Files,
            2 => Self::Osd2Objects,
            3 => Self::BlockVolume,
            4 => Self::FlexFiles,
            5 => Self::Scsi,
            other => Self::Unknown(other),
        }
    }

    /// The wire value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::NfsV41Files => 1,
            Self::Osd2Objects => 2,
            Self::BlockVolume => 3,
            Self::FlexFiles => 4,
            Self::Scsi => 5,
            Self::Unknown(v) => v,
        }
    }
}

/// What a layout permits (`layoutiomode4`, RFC 8881 sec. 3.3.20).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LayoutIoMode4 {
    /// Reading (`LAYOUTIOMODE4_READ`, 1).
    Read,
    /// Reading and writing (`LAYOUTIOMODE4_RW`, 2).
    Rw,
    /// Either; valid in `LAYOUTRETURN` and `CB_LAYOUTRECALL` only
    /// (`LAYOUTIOMODE4_ANY`, 3).
    Any,
    /// A value the RFC does not define.
    Unknown(u32),
}

impl LayoutIoMode4 {
    /// Decode the wire value.
    #[must_use]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::Read,
            2 => Self::Rw,
            3 => Self::Any,
            other => Self::Unknown(other),
        }
    }

    /// The wire value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::Read => 1,
            Self::Rw => 2,
            Self::Any => 3,
            Self::Unknown(v) => v,
        }
    }
}

/// One segment of a layout (`layout4`, RFC 8881 sec. 3.3.17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout4 {
    /// First byte of the file the segment covers.
    pub offset: u64,
    /// Bytes covered; `u64::MAX` means to the end of the file.
    pub length: u64,
    /// What the segment permits.
    pub iomode: LayoutIoMode4,
    /// The layout type, which decides how `body` is encoded.
    pub layout_type: LayoutType4,
    /// The type-specific body (`loc_body`). Decode it with
    /// [`LayoutBody::decode`](crate::pnfs::LayoutBody::decode).
    pub body: Vec<u8>,
}

impl Layout4 {
    /// True when this segment covers `file_offset` (treating `length == u64::MAX`
    /// as extending to the end of the file, RFC 8881 sec. 3.3.17).
    #[must_use]
    pub const fn contains(&self, file_offset: u64) -> bool {
        if file_offset < self.offset {
            return false;
        }
        if self.length == u64::MAX {
            return true;
        }
        file_offset - self.offset < self.length
    }

    /// Exclusive end offset of the segment, or `None` when it runs to EOF
    /// (`length == u64::MAX`) or overflows `u64`.
    #[must_use]
    pub const fn end(&self) -> Option<u64> {
        if self.length == u64::MAX { None } else { self.offset.checked_add(self.length) }
    }
}

impl XdrEncode for Layout4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u64(self.offset);
        e.u64(self.length);
        e.u32(self.iomode.as_u32());
        e.u32(self.layout_type.as_u32());
        e.opaque(&self.body);
    }
}

impl XdrDecode for Layout4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        let offset = d.u64()?;
        let length = d.u64()?;
        let iomode = LayoutIoMode4::from_u32(d.u32()?);
        let layout_type = LayoutType4::from_u32(d.u32()?);
        let body = d.opaque()?;
        Ok(Self { offset, length, iomode, layout_type, body })
    }
}

impl_pack!(Layout4);
impl_unpack!(Layout4);

/// How to reach a device named by a layout (`device_addr4`, RFC 8881
/// sec. 3.3.15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAddr4 {
    /// The layout type, which decides how `body` is encoded.
    pub layout_type: LayoutType4,
    /// The type-specific body (`da_addr_body`). Decode it with
    /// [`DeviceAddrBody::decode`](crate::pnfs::DeviceAddrBody::decode).
    pub body: Vec<u8>,
}

impl XdrEncode for DeviceAddr4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.layout_type.as_u32());
        e.opaque(&self.body);
    }
}

impl XdrDecode for DeviceAddr4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { layout_type: LayoutType4::from_u32(d.u32()?), body: d.opaque()? })
    }
}

impl_pack!(DeviceAddr4);
impl_unpack!(DeviceAddr4);

/// What the client tells the metadata server when committing or reporting
/// on a layout (`layoutupdate4`, RFC 8881 sec. 3.3.18).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutUpdate4 {
    /// The layout type, which decides how `body` is encoded.
    pub layout_type: LayoutType4,
    /// The type-specific body (`lou_body`); empty for layout types that
    /// define none.
    pub body: Vec<u8>,
}

impl LayoutUpdate4 {
    /// An update with no type-specific body.
    #[must_use]
    pub const fn empty(layout_type: LayoutType4) -> Self {
        Self { layout_type, body: Vec::new() }
    }
}

impl XdrEncode for LayoutUpdate4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.layout_type.as_u32());
        e.opaque(&self.body);
    }
}

impl XdrDecode for LayoutUpdate4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { layout_type: LayoutType4::from_u32(d.u32()?), body: d.opaque()? })
    }
}

impl_pack!(LayoutUpdate4);
impl_unpack!(LayoutUpdate4);

/// A preference for how a new file is laid out (`layouthint4`, RFC 8881
/// sec. 3.3.19), set through the `layout_hint` attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutHint4 {
    /// The layout type, which decides how `body` is encoded.
    pub layout_type: LayoutType4,
    /// The type-specific body (`loh_body`).
    pub body: Vec<u8>,
}

impl XdrEncode for LayoutHint4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.layout_type.as_u32());
        e.opaque(&self.body);
    }
}

impl XdrDecode for LayoutHint4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { layout_type: LayoutType4::from_u32(d.u32()?), body: d.opaque()? })
    }
}

/// The byte range of one file's layout being returned
/// (`layoutreturn_file4`, RFC 8881 sec. 18.44.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutReturnFile4 {
    /// First byte being returned.
    pub offset: u64,
    /// Bytes being returned; `u64::MAX` means to the end of the file.
    pub length: u64,
    /// The layout stateid.
    pub stateid: Stateid4,
    /// The type-specific body (`lrf_body`); flexible files report I/O
    /// errors and statistics here.
    pub body: Vec<u8>,
}

/// What a `LAYOUTRETURN` gives back (`layoutreturn4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayoutReturn4 {
    /// Part or all of the layout for the current filehandle
    /// (`LAYOUTRETURN4_FILE`, 1).
    File(LayoutReturnFile4),
    /// Every layout on the current filehandle's file system
    /// (`LAYOUTRETURN4_FSID`, 2).
    Fsid,
    /// Every layout the client holds (`LAYOUTRETURN4_ALL`, 3).
    All,
}

impl XdrEncode for LayoutReturn4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        match self {
            Self::File(f) => {
                e.u32(LAYOUT4_RET_REC_FILE);
                e.u64(f.offset);
                e.u64(f.length);
                e.stateid(&f.stateid);
                e.opaque(&f.body);
            },
            Self::Fsid => {
                e.u32(LAYOUT4_RET_REC_FSID);
            },
            Self::All => {
                e.u32(LAYOUT4_RET_REC_ALL);
            },
        }
    }
}

impl XdrDecode for LayoutReturn4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        match d.u32()? {
            LAYOUT4_RET_REC_FILE => Ok(Self::File(LayoutReturnFile4 { offset: d.u64()?, length: d.u64()?, stateid: d.stateid()?, body: d.opaque()? })),
            LAYOUT4_RET_REC_FSID => Ok(Self::Fsid),
            LAYOUT4_RET_REC_ALL => Ok(Self::All),
            other => Err(onc_xdr::Error::InvalidEnumValue(other)),
        }
    }
}

impl_pack!(LayoutReturn4);
impl_unpack!(LayoutReturn4);

// ---------------------------------------------------------------------------
// Delegations without an OPEN (RFC 8881 sec. 18.39, 18.49)
// ---------------------------------------------------------------------------

/// What a `WANT_DELEGATION` claims (`deleg_claim4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelegClaim4 {
    /// An ordinary request for the current filehandle (`CLAIM_FH`).
    Fh,
    /// A delegation held before the client restarted
    /// (`CLAIM_DELEG_PREV_FH`).
    DelegPrevFh,
    /// A delegation held before the server restarted, reclaimed in the
    /// grace period (`CLAIM_PREVIOUS`).
    Previous(OpenDelegationType4),
}

impl XdrEncode for DelegClaim4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        match self {
            // open_claim_type4 values (RFC 8881 sec. 18.16.1).
            Self::Fh => {
                e.u32(4);
            },
            Self::DelegPrevFh => {
                e.u32(6);
            },
            Self::Previous(kind) => {
                e.u32(1);
                e.u32(kind.as_u32());
            },
        }
    }
}

/// A granted directory delegation (`GET_DIR_DELEGATION4resok`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirDelegation4 {
    /// The directory's cookie verifier at the time of the grant.
    pub cookieverf: Verifier4,
    /// The delegation stateid.
    pub stateid: Stateid4,
    /// Notification types the server will send (`notify_type4` bits).
    pub notification: Vec<u32>,
    /// Attributes of children the server will report changes to.
    pub child_attributes: Vec<u32>,
    /// Attributes of the directory the server will report changes to.
    pub dir_attributes: Vec<u32>,
}

/// The outcome of `GET_DIR_DELEGATION` when the operation itself succeeded
/// (`GET_DIR_DELEGATION4res_non_fatal`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GetDirDelegation4 {
    /// The delegation was granted (`GDD4_OK`).
    Granted(DirDelegation4),
    /// No delegation is available now (`GDD4_UNAVAIL`).
    Unavailable {
        /// Whether the server will call back when one becomes available.
        will_signal_deleg_avail: bool,
    },
}

impl XdrDecode for GetDirDelegation4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        match d.u32()? {
            0 => {
                let cookieverf = d.fixed()?;
                let stateid = d.stateid()?;
                let notification = d.bitmap()?;
                let child_attributes = d.bitmap()?;
                let dir_attributes = d.bitmap()?;
                Ok(Self::Granted(DirDelegation4 { cookieverf, stateid, notification, child_attributes, dir_attributes }))
            },
            1 => Ok(Self::Unavailable { will_signal_deleg_avail: d.bool()? }),
            other => Err(onc_xdr::Error::InvalidEnumValue(other)),
        }
    }
}

// ---------------------------------------------------------------------------
// Directory and device notifications (RFC 8881 sec. 20.4, 20.12)
// ---------------------------------------------------------------------------

/// An attribute of a child changed (`NOTIFY4_CHANGE_CHILD_ATTRS`).
pub const NOTIFY4_CHANGE_CHILD_ATTRS: u32 = 0;
/// An attribute of the directory changed (`NOTIFY4_CHANGE_DIR_ATTRS`).
pub const NOTIFY4_CHANGE_DIR_ATTRS: u32 = 1;
/// An entry was removed (`NOTIFY4_REMOVE_ENTRY`).
pub const NOTIFY4_REMOVE_ENTRY: u32 = 2;
/// An entry was added (`NOTIFY4_ADD_ENTRY`).
pub const NOTIFY4_ADD_ENTRY: u32 = 3;
/// An entry was renamed within the directory (`NOTIFY4_RENAME_ENTRY`).
pub const NOTIFY4_RENAME_ENTRY: u32 = 4;
/// The directory's cookie verifier changed
/// (`NOTIFY4_CHANGE_COOKIE_VERIFIER`).
pub const NOTIFY4_CHANGE_COOKIE_VERIFIER: u32 = 5;

/// A device ID mapping changed (`NOTIFY_DEVICEID4_CHANGE`).
pub const NOTIFY_DEVICEID4_CHANGE: u32 = 1;
/// A device ID mapping was deleted (`NOTIFY_DEVICEID4_DELETE`).
pub const NOTIFY_DEVICEID4_DELETE: u32 = 2;

#[cfg(test)]
mod tests {
    use onc_xdr::{Pack, Unpack};

    use super::*;

    #[test]
    fn channel_attrs_size_matches_encoding() {
        for attrs in [ChannelAttrs4::default_fore(), ChannelAttrs4 { rdma_ird: Some(32), ..ChannelAttrs4::default_back() }] {
            let mut buf = Vec::new();
            assert_eq!(attrs.pack(&mut buf).unwrap(), buf.len());
            assert_eq!(attrs.packed_size(), buf.len());
            let (back, n) = ChannelAttrs4::unpack(&mut &buf[..]).unwrap();
            assert_eq!(back, attrs);
            assert_eq!(n, buf.len());
        }
    }

    #[test]
    fn callback_sec_parms_are_a_union_not_an_opaque() {
        // AUTH_NONE is the flavor alone: the arm is void.
        let mut buf = Vec::new();
        assert_eq!(CallbackSecParms4::AuthNone.pack(&mut buf).unwrap(), 4);
        assert_eq!(buf, [0, 0, 0, 0]);

        // AUTH_SYS carries authsys_parms inline, with no length before it.
        let sys = CallbackSecParms4::AuthSys(AuthSysParms { stamp: 7, machinename: "h".to_owned(), uid: 1, gid: 2, gids: vec![3] });
        let mut buf = Vec::new();
        let written = sys.pack(&mut buf).unwrap();
        assert_eq!(written, buf.len());
        assert_eq!(buf, [0, 0, 0, 1, 0, 0, 0, 7, 0, 0, 0, 1, b'h', 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 3]);
        assert_eq!(sys.packed_size(), buf.len());
    }

    #[test]
    fn layout_type_values() {
        for (v, t) in [(1, LayoutType4::NfsV41Files), (2, LayoutType4::Osd2Objects), (3, LayoutType4::BlockVolume), (4, LayoutType4::FlexFiles), (5, LayoutType4::Scsi), (99, LayoutType4::Unknown(99))] {
            assert_eq!(LayoutType4::from_u32(v), t);
            assert_eq!(t.as_u32(), v);
        }
    }

    #[test]
    fn channel_directions() {
        assert_eq!(ChannelDirFromClient4::BackOrBoth.as_u32(), 7);
        assert!(ChannelDirFromServer4::from_u32(3).has_backchannel());
        assert!(!ChannelDirFromServer4::from_u32(1).has_backchannel());
    }
}
