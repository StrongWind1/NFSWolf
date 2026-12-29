//! NFSv4 XDR types -- RFC 7530 (v4.0), RFC 8881 (v4.1), RFC 7862 (v4.2).
//!
//! All NFSv4.0 operations (ops 3-39), NFSv4.1 operations (ops 40-58), and
//! NFSv4.2 operations (ops 59-71) plus ILLEGAL (op 10044) are representable
//! in `ArgOp` (request) and `ResOpData` (response). Wire types implement
//! `onc_xdr::Pack` (request side), `onc_xdr::Unpack` (response side), or both.

use std::io::{Read, Write};

use onc_xdr::{Opaque, Pack, Unpack};

use crate::xdr::{Dec, Enc, XdrDecode, XdrEncode, impl_pack, impl_unpack};

pub use crate::attr::{FATTR4_SEC_LABEL, Fattr4Decoded};
pub use crate::ops::{ArgOp, CompoundArgs, CompoundBuilder};
pub use crate::res::{CompoundRes, DirEntry4, ResOp, ResOpData};
pub use crate::wire_v41::NfsImplId4;
pub use crate::wire_v42::{ACCESS4_XALIST, ACCESS4_XAREAD, ACCESS4_XAWRITE};

/// NFSv4 RPC program number (shared with NFSv2/v3 -- version distinguishes; RFC 7530 S15).
pub const NFS4_PROGRAM: u32 = 100_003;

/// NFSv4 version number (RFC 7530 S15).
pub const NFS4_VERSION: u32 = 4;

/// NFSv4.0 minor version for COMPOUND (RFC 7530 S15.2).
pub const NFS40_MINORVERSION: u32 = 0;

/// NFSv4.1 minor version for COMPOUND (RFC 8881 S2.10.6.4).
pub const NFS41_MINORVERSION: u32 = 1;

/// NFSv4.2 minor version for COMPOUND (RFC 7862 S1.1).
pub const NFS42_MINORVERSION: u32 = 2;

/// NULL procedure (procedure 0, RFC 7530 S15.1): takes void, returns void.
pub const NFS4_PROC_NULL: u32 = 0;

/// COMPOUND is the sole non-NULL procedure in NFSv4 (RFC 7530 S15.2).
/// All operations are batched inside a single COMPOUND call.
pub const NFS4_PROC_COMPOUND: u32 = 1;

// --- NFSv4 wire-format size and numeric limit constants (RFC 7531 p. 5, RFC 5662) ---

/// Maximum NFSv4 file handle size in bytes (RFC 7530 S4).
pub const NFS4_FHSIZE: usize = 128;
/// Verifier size in bytes (RFC 7530 S2.1).
pub const NFS4_VERIFIER_SIZE: usize = 8;
/// Stateid "other" field size in bytes (RFC 7530 S2.2.16).
pub const NFS4_OTHER_SIZE: usize = 12;
/// Maximum opaque data size in bytes (RFC 7530 S2.2).
pub const NFS4_OPAQUE_LIMIT: usize = 1024;
/// Maximum signed 64-bit integer (`NFS4_INT64_MAX`, RFC 7531 p. 5).
pub const NFS4_INT64_MAX: i64 = 0x7fff_ffff_ffff_ffff;
/// Maximum unsigned 64-bit integer (`NFS4_UINT64_MAX`, RFC 7531 p. 5).
pub const NFS4_UINT64_MAX: u64 = 0xffff_ffff_ffff_ffff;
/// Maximum signed 32-bit integer (`NFS4_INT32_MAX`, RFC 7531 p. 5).
pub const NFS4_INT32_MAX: i32 = 0x7fff_ffff;
/// Maximum unsigned 32-bit integer (`NFS4_UINT32_MAX`, RFC 7531 p. 5).
pub const NFS4_UINT32_MAX: u32 = 0xffff_ffff;
/// Maximum file length (`NFS4_MAXFILELEN`, RFC 5662 / RFC 7863).
pub const NFS4_MAXFILELEN: u64 = 0xffff_ffff_ffff_ffff;
/// Maximum file offset (`NFS4_MAXFILEOFF`, RFC 5662 / RFC 7863).
pub const NFS4_MAXFILEOFF: u64 = 0xffff_ffff_ffff_fffe;

// --- OPEN share reservations and result flags (RFC 7530 sec. 16.16.1, RFC 8881 sec. 18.16.1, RFC 9754 sec. 4) ---

/// `OPEN4_SHARE_ACCESS_READ`: open for reading.
pub const OPEN4_SHARE_ACCESS_READ: u32 = 0x0000_0001;
/// `OPEN4_SHARE_ACCESS_WRITE`: open for writing.
pub const OPEN4_SHARE_ACCESS_WRITE: u32 = 0x0000_0002;
/// `OPEN4_SHARE_ACCESS_BOTH`: open for reading and writing.
pub const OPEN4_SHARE_ACCESS_BOTH: u32 = 0x0000_0003;
/// `OPEN4_SHARE_DENY_NONE`: deny other opens nothing.
pub const OPEN4_SHARE_DENY_NONE: u32 = 0x0000_0000;
/// `OPEN4_SHARE_DENY_READ`: deny other opens read access.
pub const OPEN4_SHARE_DENY_READ: u32 = 0x0000_0001;
/// `OPEN4_SHARE_DENY_WRITE`: deny other opens write access.
pub const OPEN4_SHARE_DENY_WRITE: u32 = 0x0000_0002;
/// `OPEN4_SHARE_DENY_BOTH`: deny other opens any access.
pub const OPEN4_SHARE_DENY_BOTH: u32 = 0x0000_0003;
/// `OPEN4_RESULT_CONFIRM`: the client must send `OPEN_CONFIRM` before using
/// the open (NFSv4.0 only).
pub const OPEN4_RESULT_CONFIRM: u32 = 0x0000_0002;
/// `OPEN4_RESULT_LOCKTYPE_POSIX`: byte-range locks on the file behave as
/// POSIX locks do.
pub const OPEN4_RESULT_LOCKTYPE_POSIX: u32 = 0x0000_0004;
/// `OPEN4_RESULT_PRESERVE_UNLINKED`: the server keeps the file while it is
/// open even after its last name is removed (RFC 8881 sec. 18.16.1).
pub const OPEN4_RESULT_PRESERVE_UNLINKED: u32 = 0x0000_0008;
/// `OPEN4_RESULT_NO_OPEN_STATEID`: the server returned a delegation in lieu
/// of an open stateid (`OPEN4_SHARE_ACCESS_WANT_OPEN_XOR_DELEGATION`,
/// RFC 9754 sec. 4). The returned `stateid` is all zeros and no `CLOSE` is
/// sent for it.
pub const OPEN4_RESULT_NO_OPEN_STATEID: u32 = 0x0000_0010;
/// `OPEN4_RESULT_MAY_NOTIFY_LOCK`: the server may send `CB_NOTIFY_LOCK` when
/// a lock the client was denied becomes available (RFC 8881 sec. 18.16.1).
pub const OPEN4_RESULT_MAY_NOTIFY_LOCK: u32 = 0x0000_0020;

// --- ACCESS rights (RFC 7530 sec. 16.1.1) ---

/// `ACCESS4_READ`: read a file's data or a directory's entries.
pub const ACCESS4_READ: u32 = 0x0000_0001;
/// `ACCESS4_LOOKUP`: look up a name in a directory.
pub const ACCESS4_LOOKUP: u32 = 0x0000_0002;
/// `ACCESS4_MODIFY`: rewrite existing data or attributes.
pub const ACCESS4_MODIFY: u32 = 0x0000_0004;
/// `ACCESS4_EXTEND`: write new data or add directory entries.
pub const ACCESS4_EXTEND: u32 = 0x0000_0008;
/// `ACCESS4_DELETE`: delete an entry from a directory.
pub const ACCESS4_DELETE: u32 = 0x0000_0010;
/// `ACCESS4_EXECUTE`: execute a file.
pub const ACCESS4_EXECUTE: u32 = 0x0000_0020;

// --- Filehandle expiration flags (RFC 7530 sec. 4.2.3, RFC 7531 p. 12) ---

/// `FH4_PERSISTENT`: filehandle never expires until the object is removed.
pub const FH4_PERSISTENT: u32 = 0x0000_0000;
/// `FH4_NOEXPIRE_WITH_OPEN`: volatile handle does not expire while open.
pub const FH4_NOEXPIRE_WITH_OPEN: u32 = 0x0000_0001;
/// `FH4_VOLATILE_ANY`: filehandle may expire at any time.
pub const FH4_VOLATILE_ANY: u32 = 0x0000_0002;
/// `FH4_VOL_MIGRATION`: filehandle may expire upon filesystem migration.
pub const FH4_VOL_MIGRATION: u32 = 0x0000_0004;
/// `FH4_VOL_RENAME`: filehandle may expire upon rename.
pub const FH4_VOL_RENAME: u32 = 0x0000_0008;

// --- ACL & ACE constants (RFC 7530 sec. 6.2.1, RFC 8881 sec. 6.2.1 & 6.4.3) ---

/// `ACL4_SUPPORT_ALLOW_ACL`: server supports ALLOW ACEs (RFC 7530 sec. 6.2.1.2).
pub const ACL4_SUPPORT_ALLOW_ACL: u32 = 0x0000_0001;
/// `ACL4_SUPPORT_DENY_ACL`: server supports DENY ACEs (RFC 7530 sec. 6.2.1.2).
pub const ACL4_SUPPORT_DENY_ACL: u32 = 0x0000_0002;
/// `ACL4_SUPPORT_AUDIT_ACL`: server supports AUDIT ACEs (RFC 7530 sec. 6.2.1.2).
pub const ACL4_SUPPORT_AUDIT_ACL: u32 = 0x0000_0004;
/// `ACL4_SUPPORT_ALARM_ACL`: server supports ALARM ACEs (RFC 7530 sec. 6.2.1.2).
pub const ACL4_SUPPORT_ALARM_ACL: u32 = 0x0000_0008;

/// `ACL4_AUTO_INHERIT`: ACL participates in automatic inheritance (RFC 8881 sec. 6.4.3.2).
pub const ACL4_AUTO_INHERIT: u32 = 0x0000_0001;
/// `ACL4_PROTECTED`: ACL is protected from automatic inheritance (RFC 8881 sec. 6.4.3.2).
pub const ACL4_PROTECTED: u32 = 0x0000_0002;
/// `ACL4_DEFAULTED`: ACL was defaulted by the server (RFC 8881 sec. 6.4.3.2).
pub const ACL4_DEFAULTED: u32 = 0x0000_0004;

/// `ACE4_ACCESS_ALLOWED_ACE_TYPE`: allow access (RFC 7530 sec. 6.2.1.1).
pub const ACE4_ACCESS_ALLOWED_ACE_TYPE: u32 = 0x0000_0000;
/// `ACE4_ACCESS_DENIED_ACE_TYPE`: deny access (RFC 7530 sec. 6.2.1.1).
pub const ACE4_ACCESS_DENIED_ACE_TYPE: u32 = 0x0000_0001;
/// `ACE4_SYSTEM_AUDIT_ACE_TYPE`: log access attempts (RFC 7530 sec. 6.2.1.1).
pub const ACE4_SYSTEM_AUDIT_ACE_TYPE: u32 = 0x0000_0002;
/// `ACE4_SYSTEM_ALARM_ACE_TYPE`: raise an alarm on access (RFC 7530 sec. 6.2.1.1).
pub const ACE4_SYSTEM_ALARM_ACE_TYPE: u32 = 0x0000_0003;

/// `ACE4_FILE_INHERIT_ACE`: inherited by newly created files (RFC 7530 sec. 6.2.1.4).
pub const ACE4_FILE_INHERIT_ACE: u32 = 0x0000_0001;
/// `ACE4_DIRECTORY_INHERIT_ACE`: inherited by newly created subdirectories (RFC 7530 sec. 6.2.1.4).
pub const ACE4_DIRECTORY_INHERIT_ACE: u32 = 0x0000_0002;
/// `ACE4_NO_PROPAGATE_INHERIT_ACE`: do not propagate inheritance further (RFC 7530 sec. 6.2.1.4).
pub const ACE4_NO_PROPAGATE_INHERIT_ACE: u32 = 0x0000_0004;
/// `ACE4_INHERIT_ONLY_ACE`: applies only to children, not this directory (RFC 7530 sec. 6.2.1.4).
pub const ACE4_INHERIT_ONLY_ACE: u32 = 0x0000_0008;
/// `ACE4_SUCCESSFUL_ACCESS_ACE_FLAG`: audit/alarm on successful access (RFC 7530 sec. 6.2.1.4).
pub const ACE4_SUCCESSFUL_ACCESS_ACE_FLAG: u32 = 0x0000_0010;
/// `ACE4_FAILED_ACCESS_ACE_FLAG`: audit/alarm on failed access (RFC 7530 sec. 6.2.1.4).
pub const ACE4_FAILED_ACCESS_ACE_FLAG: u32 = 0x0000_0020;
/// `ACE4_IDENTIFIER_GROUP`: `who` names a group (RFC 7530 sec. 6.2.1.4).
pub const ACE4_IDENTIFIER_GROUP: u32 = 0x0000_0040;
/// `ACE4_INHERITED_ACE`: ACE was inherited from a parent directory (RFC 8881 sec. 6.2.1.4).
pub const ACE4_INHERITED_ACE: u32 = 0x0000_0080;

/// `ACE4_READ_DATA`: read file data (RFC 7530 sec. 6.2.1.3).
pub const ACE4_READ_DATA: u32 = 0x0000_0001;
/// `ACE4_LIST_DIRECTORY`: list directory entries (RFC 7530 sec. 6.2.1.3).
pub const ACE4_LIST_DIRECTORY: u32 = 0x0000_0001;
/// `ACE4_WRITE_DATA`: modify file data (RFC 7530 sec. 6.2.1.3).
pub const ACE4_WRITE_DATA: u32 = 0x0000_0002;
/// `ACE4_ADD_FILE`: add a file to a directory (RFC 7530 sec. 6.2.1.3).
pub const ACE4_ADD_FILE: u32 = 0x0000_0002;
/// `ACE4_APPEND_DATA`: append to a file (RFC 7530 sec. 6.2.1.3).
pub const ACE4_APPEND_DATA: u32 = 0x0000_0004;
/// `ACE4_ADD_SUBDIRECTORY`: create a subdirectory (RFC 7530 sec. 6.2.1.3).
pub const ACE4_ADD_SUBDIRECTORY: u32 = 0x0000_0004;
/// `ACE4_READ_NAMED_ATTRS`: read named attributes (RFC 7530 sec. 6.2.1.3).
pub const ACE4_READ_NAMED_ATTRS: u32 = 0x0000_0008;
/// `ACE4_WRITE_NAMED_ATTRS`: write named attributes (RFC 7530 sec. 6.2.1.3).
pub const ACE4_WRITE_NAMED_ATTRS: u32 = 0x0000_0010;
/// `ACE4_EXECUTE`: execute file or traverse directory (RFC 7530 sec. 6.2.1.3).
pub const ACE4_EXECUTE: u32 = 0x0000_0020;
/// `ACE4_DELETE_CHILD`: delete a child of a directory (RFC 7530 sec. 6.2.1.3).
pub const ACE4_DELETE_CHILD: u32 = 0x0000_0040;
/// `ACE4_READ_ATTRIBUTES`: read basic attributes (RFC 7530 sec. 6.2.1.3).
pub const ACE4_READ_ATTRIBUTES: u32 = 0x0000_0080;
/// `ACE4_WRITE_ATTRIBUTES`: change basic attributes (RFC 7530 sec. 6.2.1.3).
pub const ACE4_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
/// `ACE4_WRITE_RETENTION`: change retention attributes (RFC 8881 sec. 6.2.1.3).
pub const ACE4_WRITE_RETENTION: u32 = 0x0000_0200;
/// `ACE4_WRITE_RETENTION_HOLD`: change retention hold attributes (RFC 8881 sec. 6.2.1.3).
pub const ACE4_WRITE_RETENTION_HOLD: u32 = 0x0000_0400;
/// `ACE4_DELETE`: delete the object itself (RFC 7530 sec. 6.2.1.3).
pub const ACE4_DELETE: u32 = 0x0001_0000;
/// `ACE4_READ_ACL`: read the ACL (RFC 7530 sec. 6.2.1.3).
pub const ACE4_READ_ACL: u32 = 0x0002_0000;
/// `ACE4_WRITE_ACL`: write the ACL (RFC 7530 sec. 6.2.1.3).
pub const ACE4_WRITE_ACL: u32 = 0x0004_0000;
/// `ACE4_WRITE_OWNER`: change owner and owning group (RFC 7530 sec. 6.2.1.3).
pub const ACE4_WRITE_OWNER: u32 = 0x0008_0000;
/// `ACE4_SYNCHRONIZE`: synchronize access (RFC 7530 sec. 6.2.1.3).
pub const ACE4_SYNCHRONIZE: u32 = 0x0010_0000;
/// `ACE4_GENERIC_READ`: generic read mask (RFC 7530 sec. 6.2.1.3.1).
pub const ACE4_GENERIC_READ: u32 = 0x0012_0081;
/// `ACE4_GENERIC_WRITE`: generic write mask (RFC 7530 sec. 6.2.1.3.1).
pub const ACE4_GENERIC_WRITE: u32 = 0x0016_0106;
/// `ACE4_GENERIC_EXECUTE`: generic execute mask (RFC 7530 sec. 6.2.1.3.1).
pub const ACE4_GENERIC_EXECUTE: u32 = 0x0012_00A0;

// --- Special ACE `who` identifiers (RFC 7530 sec. 6.2.1.5 Table 5) ---

/// Special `who` identifier for the object's owner.
pub const ACE4_WHO_OWNER: &str = "OWNER@";
/// Special `who` identifier for the object's owning group.
pub const ACE4_WHO_GROUP: &str = "GROUP@";
/// Special `who` identifier for everyone (world).
pub const ACE4_WHO_EVERYONE: &str = "EVERYONE@";
/// Special `who` identifier for interactive users.
pub const ACE4_WHO_INTERACTIVE: &str = "INTERACTIVE@";
/// Special `who` identifier for network-logged-in users.
pub const ACE4_WHO_NETWORK: &str = "NETWORK@";
/// Special `who` identifier for dialup users.
pub const ACE4_WHO_DIALUP: &str = "DIALUP@";
/// Special `who` identifier for batch jobs.
pub const ACE4_WHO_BATCH: &str = "BATCH@";
/// Special `who` identifier for unauthenticated access.
pub const ACE4_WHO_ANONYMOUS: &str = "ANONYMOUS@";
/// Special `who` identifier for any authenticated user.
pub const ACE4_WHO_AUTHENTICATED: &str = "AUTHENTICATED@";
/// Special `who` identifier for system services.
pub const ACE4_WHO_SERVICE: &str = "SERVICE@";

// --- Mode bits (RFC 7530 sec. 6.2.2, RFC 7531 p. 12) ---

/// `MODE4_SUID`: set-user-ID on execution.
pub const MODE4_SUID: u32 = 0x800;
/// `MODE4_SGID`: set-group-ID on execution.
pub const MODE4_SGID: u32 = 0x400;
/// `MODE4_SVTX`: save text / sticky bit.
pub const MODE4_SVTX: u32 = 0x200;
/// `MODE4_RUSR`: read permission for owner.
pub const MODE4_RUSR: u32 = 0x100;
/// `MODE4_WUSR`: write permission for owner.
pub const MODE4_WUSR: u32 = 0x080;
/// `MODE4_XUSR`: execute/search permission for owner.
pub const MODE4_XUSR: u32 = 0x040;
/// `MODE4_RGRP`: read permission for group.
pub const MODE4_RGRP: u32 = 0x020;
/// `MODE4_WGRP`: write permission for group.
pub const MODE4_WGRP: u32 = 0x010;
/// `MODE4_XGRP`: execute/search permission for group.
pub const MODE4_XGRP: u32 = 0x008;
/// `MODE4_ROTH`: read permission for others.
pub const MODE4_ROTH: u32 = 0x004;
/// `MODE4_WOTH`: write permission for others.
pub const MODE4_WOTH: u32 = 0x002;
/// `MODE4_XOTH`: execute/search permission for others.
pub const MODE4_XOTH: u32 = 0x001;

// --- RPCSEC_GSS security flavor and service constants (RFC 7530 sec. 3.2.1.1, RFC 2203 sec. 5.2.2) ---

/// `RPCSEC_GSS`: ONC RPC authentication flavor 6 (RFC 2203 sec. 5.1).
pub const RPCSEC_GSS: u32 = 6;
/// `rpc_gss_svc_none` (1): authentication only, no per-message protection.
pub const RPC_GSS_SVC_NONE: u32 = 1;
/// `rpc_gss_svc_integrity` (2): per-message MIC integrity protection.
pub const RPC_GSS_SVC_INTEGRITY: u32 = 2;
/// `rpc_gss_svc_privacy` (3): per-message encryption.
pub const RPC_GSS_SVC_PRIVACY: u32 = 3;
/// Kerberos V5 GSS-API mechanism OID (`1.2.840.113554.1.2.2`, RFC 1964 / RFC 7530 sec. 3.2.1.1)
/// as DER value octets.
pub const KRB5_MECH_OID: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];
/// Pseudo-flavor for Kerberos V5 authentication (`krb5`, RFC 7530 sec. 3.2.1.1).
pub const RPCSEC_GSS_KRB5: u32 = 390_003;
/// Pseudo-flavor for Kerberos V5 integrity (`krb5i`, RFC 7530 sec. 3.2.1.1).
pub const RPCSEC_GSS_KRB5I: u32 = 390_004;
/// Pseudo-flavor for Kerberos V5 privacy (`krb5p`, RFC 7530 sec. 3.2.1.1).
pub const RPCSEC_GSS_KRB5P: u32 = 390_005;

// --- XDR helpers ---

/// Pack XDR opaque<> (variable-length): 4-byte length + bytes + padding.
fn pack_opaque(data: &[u8], out: &mut impl Write) -> onc_xdr::Result<usize> {
    let len = u32::try_from(data.len()).map_err(|_| onc_xdr::Error::ObjectTooLarge(data.len()))?;
    let mut n = len.pack(out)?;
    out.write_all(data).map_err(onc_xdr::Error::Io)?;
    n += data.len();
    let pad = (4 - (data.len() % 4)) % 4;
    onc_xdr::write_pad(out, pad)?;
    n += pad;
    Ok(n)
}

const fn opaque_packed_size(data: &[u8]) -> usize {
    let len = data.len();
    4 + len + (4 - (len % 4)) % 4
}

// --- NFSv4 typed enums ---

/// Write stability level (RFC 7530 S16.36).
///
/// Controls how the server commits data to stable storage before replying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StableHow4 {
    /// Server may cache the data without flushing (RFC 7530 S16.36).  Wire value 0.
    Unstable,
    /// Data is on stable storage, metadata may be cached (RFC 7530 S16.36).  Wire value 1.
    DataSync,
    /// Data and metadata are both on stable storage (RFC 7530 S16.36).  Wire value 2.
    FileSync,
    /// Unrecognized stability level from the wire.
    Unknown(u32),
}

impl StableHow4 {
    /// Decode a u32 from the wire into a known variant or `Unknown`.
    #[must_use]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::Unstable,
            1 => Self::DataSync,
            2 => Self::FileSync,
            other => Self::Unknown(other),
        }
    }

    /// Convert back to the raw u32 wire value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::Unstable => 0,
            Self::DataSync => 1,
            Self::FileSync => 2,
            Self::Unknown(v) => v,
        }
    }
}

impl Pack for StableHow4 {
    fn packed_size(&self) -> usize {
        4
    }

    fn pack(&self, out: &mut impl Write) -> onc_xdr::Result<usize> {
        self.as_u32().pack(out)
    }
}

impl Unpack for StableHow4 {
    fn unpack(input: &mut impl Read) -> onc_xdr::Result<(Self, usize)> {
        let (v, n) = u32::unpack(input)?;
        Ok((Self::from_u32(v), n))
    }
}

/// A read delegation (`open_read_delegation4`, RFC 7530 sec. 16.16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadDelegation4 {
    /// Stateid for the delegation.
    pub stateid: Stateid4,
    /// True when the delegation is already being recalled; set only for
    /// delegations obtained by reclaim.
    pub recall: bool,
    /// Who may open the file for reading without an ACCESS call.
    pub permissions: NfsAce4,
}

/// A write delegation (`open_write_delegation4`, RFC 7530 sec. 16.16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteDelegation4 {
    /// Stateid for the delegation.
    pub stateid: Stateid4,
    /// True when the delegation is already being recalled; set only for
    /// delegations obtained by reclaim.
    pub recall: bool,
    /// How much the client may write before it must flush to the server.
    pub space_limit: SpaceLimit4,
    /// Who may open the file without an ACCESS call.
    pub permissions: NfsAce4,
}

/// Why an NFSv4.1 server granted no delegation (`why_no_delegation4`,
/// RFC 8881 sec. 18.16.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WhyNoDelegation4 {
    /// The client did not ask for one (`WND4_NOT_WANTED`, 0).
    NotWanted,
    /// Another client's use of the file conflicts (`WND4_CONTENTION`, 1).
    Contention,
    /// The server is short of resources (`WND4_RESOURCE`, 2).
    Resource,
    /// The server does not delegate this file type
    /// (`WND4_NOT_SUPP_FTYPE`, 3).
    NotSuppFtype,
    /// The server does not grant write delegations on this file type
    /// (`WND4_WRITE_DELEG_NOT_SUPP_FTYPE`, 4).
    WriteDelegNotSuppFtype,
    /// The server does not upgrade a read delegation to write
    /// (`WND4_NOT_SUPP_UPGRADE`, 5).
    NotSuppUpgrade,
    /// The server does not downgrade a write delegation to read
    /// (`WND4_NOT_SUPP_DOWNGRADE`, 6).
    NotSuppDowngrade,
    /// The client cancelled its want (`WND4_CANCELLED`, 7).
    Cancelled,
    /// The object is a directory (`WND4_IS_DIR`, 8).
    IsDir,
    /// A reason the RFC does not define.
    Other(u32),
}

impl WhyNoDelegation4 {
    /// Decode the wire value.
    #[must_use]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::NotWanted,
            1 => Self::Contention,
            2 => Self::Resource,
            3 => Self::NotSuppFtype,
            4 => Self::WriteDelegNotSuppFtype,
            5 => Self::NotSuppUpgrade,
            6 => Self::NotSuppDowngrade,
            7 => Self::Cancelled,
            8 => Self::IsDir,
            other => Self::Other(other),
        }
    }

    /// The wire value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::NotWanted => 0,
            Self::Contention => 1,
            Self::Resource => 2,
            Self::NotSuppFtype => 3,
            Self::WriteDelegNotSuppFtype => 4,
            Self::NotSuppUpgrade => 5,
            Self::NotSuppDowngrade => 6,
            Self::Cancelled => 7,
            Self::IsDir => 8,
            Self::Other(v) => v,
        }
    }
}

/// The delegation part of an OPEN result (`open_delegation4`,
/// RFC 7530 sec. 16.16, RFC 8881 sec. 18.16, RFC 9754 sec. 5).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenDelegation4 {
    /// No delegation (`OPEN_DELEGATE_NONE`, 0).
    None,
    /// A read delegation (`OPEN_DELEGATE_READ`, 1).
    Read(ReadDelegation4),
    /// A write delegation (`OPEN_DELEGATE_WRITE`, 2).
    Write(WriteDelegation4),
    /// No delegation, with the reason (`OPEN_DELEGATE_NONE_EXT`, 3;
    /// `open_none_delegation4`). What an NFSv4.1 server returns in place of
    /// `OPEN_DELEGATE_NONE`.
    NoneExt {
        /// Why not.
        why: WhyNoDelegation4,
        /// Whether the server will tell the client when it can have one:
        /// for `Contention`, by pushing the delegation with `CB_PUSH_DELEG`
        /// (`ond_server_will_push_deleg`); for `Resource`, by signalling
        /// with `CB_RECALLABLE_OBJ_AVAIL` (`ond_server_will_signal_avail`).
        /// False for every other reason, whose union arm is void.
        will_notify: bool,
    },
    /// A read delegation under which the client keeps the file's timestamps
    /// (`OPEN_DELEGATE_READ_ATTRS_DELEG`, 4).
    ReadAttrsDeleg(ReadDelegation4),
    /// A write delegation under which the client keeps the file's timestamps
    /// (`OPEN_DELEGATE_WRITE_ATTRS_DELEG`, 5).
    WriteAttrsDeleg(WriteDelegation4),
}

impl OpenDelegation4 {
    /// The delegation stateid, when one was granted.
    #[must_use]
    pub const fn stateid(&self) -> Option<Stateid4> {
        match self {
            Self::Read(d) | Self::ReadAttrsDeleg(d) => Some(d.stateid),
            Self::Write(d) | Self::WriteAttrsDeleg(d) => Some(d.stateid),
            Self::None | Self::NoneExt { .. } => None,
        }
    }

    /// The kind of delegation this is.
    #[must_use]
    pub const fn delegation_type(&self) -> OpenDelegationType4 {
        match self {
            Self::None => OpenDelegationType4::None,
            Self::Read(_) => OpenDelegationType4::Read,
            Self::Write(_) => OpenDelegationType4::Write,
            Self::NoneExt { .. } => OpenDelegationType4::NoneExt,
            Self::ReadAttrsDeleg(_) => OpenDelegationType4::ReadAttrsDeleg,
            Self::WriteAttrsDeleg(_) => OpenDelegationType4::WriteAttrsDeleg,
        }
    }
}

impl XdrDecode for ReadDelegation4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { stateid: d.stateid()?, recall: d.bool()?, permissions: d.get()? })
    }
}

impl XdrDecode for WriteDelegation4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { stateid: d.stateid()?, recall: d.bool()?, space_limit: d.dec()?, permissions: d.get()? })
    }
}

impl XdrDecode for OpenDelegation4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        match d.u32()? {
            0 => Ok(Self::None),
            1 => Ok(Self::Read(d.dec()?)),
            2 => Ok(Self::Write(d.dec()?)),
            3 => {
                let why = WhyNoDelegation4::from_u32(d.u32()?);
                // Only these two arms carry a bool; the rest are void.
                let will_notify = matches!(why, WhyNoDelegation4::Contention | WhyNoDelegation4::Resource) && d.bool()?;
                Ok(Self::NoneExt { why, will_notify })
            },
            4 => Ok(Self::ReadAttrsDeleg(d.dec()?)),
            5 => Ok(Self::WriteAttrsDeleg(d.dec()?)),
            other => Err(onc_xdr::Error::InvalidEnumValue(other)),
        }
    }
}

impl_unpack!(OpenDelegation4);

/// How much a client holding a write delegation may write before flushing
/// (`nfs_space_limit4`, RFC 7530 sec. 16.16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpaceLimit4 {
    /// Up to this file size, in bytes (`NFS_LIMIT_SIZE`, 1).
    Size(u64),
    /// Up to this many blocks (`NFS_LIMIT_BLOCKS`, 2;
    /// `nfs_modified_limit4`).
    Blocks {
        /// Number of blocks.
        num_blocks: u32,
        /// Size of each block, in bytes.
        bytes_per_block: u32,
    },
}

impl XdrDecode for SpaceLimit4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        match d.u32()? {
            1 => Ok(Self::Size(d.u64()?)),
            2 => Ok(Self::Blocks { num_blocks: d.u32()?, bytes_per_block: d.u32()? }),
            other => Err(onc_xdr::Error::InvalidEnumValue(other)),
        }
    }
}

/// Open delegation type (RFC 7530 S16.16).
///
/// Indicates whether and what kind of delegation the server granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenDelegationType4 {
    /// No delegation granted (RFC 7530 S16.16).  Wire value 0.
    None,
    /// Read delegation granted (RFC 7530 S16.16).  Wire value 1.
    Read,
    /// Write delegation granted (RFC 7530 S16.16).  Wire value 2.
    Write,
    /// No delegation, with a reason (RFC 8881 sec. 18.16.3).  Wire value 3.
    NoneExt,
    /// Read delegation with delegated timestamps (RFC 9754 sec. 5).  Wire value 4.
    ReadAttrsDeleg,
    /// Write delegation with delegated timestamps (RFC 9754 sec. 5).  Wire value 5.
    WriteAttrsDeleg,
    /// Unrecognized delegation type from the wire.
    Unknown(u32),
}

impl OpenDelegationType4 {
    /// Decode a u32 from the wire into a known variant or `Unknown`.
    #[must_use]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::None,
            1 => Self::Read,
            2 => Self::Write,
            3 => Self::NoneExt,
            4 => Self::ReadAttrsDeleg,
            5 => Self::WriteAttrsDeleg,
            other => Self::Unknown(other),
        }
    }

    /// Convert back to the raw u32 wire value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Read => 1,
            Self::Write => 2,
            Self::NoneExt => 3,
            Self::ReadAttrsDeleg => 4,
            Self::WriteAttrsDeleg => 5,
            Self::Unknown(v) => v,
        }
    }
}

impl Pack for OpenDelegationType4 {
    fn packed_size(&self) -> usize {
        4
    }

    fn pack(&self, out: &mut impl Write) -> onc_xdr::Result<usize> {
        self.as_u32().pack(out)
    }
}

impl Unpack for OpenDelegationType4 {
    fn unpack(input: &mut impl Read) -> onc_xdr::Result<(Self, usize)> {
        let (v, n) = u32::unpack(input)?;
        Ok((Self::from_u32(v), n))
    }
}

/// File creation mode for OPEN with `OPEN4_CREATE` (RFC 7530 S16.16).
///
/// Controls whether the server creates a new file or fails if one exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CreateMode4 {
    /// Create with no existence check (RFC 7530 S16.16).  Wire value 0.
    Unchecked,
    /// Fail if the file already exists (RFC 7530 S16.16).  Wire value 1.
    Guarded,
    /// Create exclusively using a verifier (RFC 7530 S16.16).  Wire value 2.
    Exclusive,
    /// Create exclusively using a verifier, with attributes
    /// (RFC 8881 sec. 18.16.3).  Wire value 3.
    Exclusive41,
    /// Unrecognized creation mode from the wire.
    Unknown(u32),
}

impl CreateMode4 {
    /// Decode a u32 from the wire into a known variant or `Unknown`.
    #[must_use]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::Unchecked,
            1 => Self::Guarded,
            2 => Self::Exclusive,
            3 => Self::Exclusive41,
            other => Self::Unknown(other),
        }
    }

    /// Convert back to the raw u32 wire value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::Unchecked => 0,
            Self::Guarded => 1,
            Self::Exclusive => 2,
            Self::Exclusive41 => 3,
            Self::Unknown(v) => v,
        }
    }
}

impl Pack for CreateMode4 {
    fn packed_size(&self) -> usize {
        4
    }

    fn pack(&self, out: &mut impl Write) -> onc_xdr::Result<usize> {
        self.as_u32().pack(out)
    }
}

impl Unpack for CreateMode4 {
    fn unpack(input: &mut impl Read) -> onc_xdr::Result<(Self, usize)> {
        let (v, n) = u32::unpack(input)?;
        Ok((Self::from_u32(v), n))
    }
}

/// OPEN type: whether to create the file (RFC 7530 S16.16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenType4 {
    /// Open existing file, do not create (RFC 7530 S16.16).  Wire value 0.
    NoCreate,
    /// Create the file if it does not exist (RFC 7530 S16.16).  Wire value 1.
    Create,
    /// Unrecognized open type from the wire.
    Unknown(u32),
}

impl OpenType4 {
    /// Decode a u32 from the wire into a known variant or `Unknown`.
    #[must_use]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::NoCreate,
            1 => Self::Create,
            other => Self::Unknown(other),
        }
    }

    /// Convert back to the raw u32 wire value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::NoCreate => 0,
            Self::Create => 1,
            Self::Unknown(v) => v,
        }
    }
}

impl Pack for OpenType4 {
    fn packed_size(&self) -> usize {
        4
    }

    fn pack(&self, out: &mut impl Write) -> onc_xdr::Result<usize> {
        self.as_u32().pack(out)
    }
}

impl Unpack for OpenType4 {
    fn unpack(input: &mut impl Read) -> onc_xdr::Result<(Self, usize)> {
        let (v, n) = u32::unpack(input)?;
        Ok((Self::from_u32(v), n))
    }
}

/// OPEN claim type (RFC 7530 S16.16).
///
/// Determines how the client identifies the file to open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenClaimType4 {
    /// Open by name in the current directory (RFC 7530 S16.16).  Wire value 0.
    Null,
    /// Reclaim a previous open after server reboot (RFC 7530 S16.16).  Wire value 1.
    Previous,
    /// Open using a current delegation (RFC 7530 S16.16).  Wire value 2.
    DelegateCur,
    /// Open using a previous delegation (RFC 7530 S16.16).  Wire value 3.
    DelegatePrev,
    /// Open the current filehandle (RFC 8881 sec. 18.16.3).  Wire value 4.
    Fh,
    /// Open the current filehandle under a current delegation
    /// (RFC 8881 sec. 18.16.3).  Wire value 5.
    DelegCurFh,
    /// Open the current filehandle under a previous delegation
    /// (RFC 8881 sec. 18.16.3).  Wire value 6.
    DelegPrevFh,
    /// Unrecognized claim type from the wire.
    Unknown(u32),
}

impl OpenClaimType4 {
    /// Decode a u32 from the wire into a known variant or `Unknown`.
    #[must_use]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::Null,
            1 => Self::Previous,
            2 => Self::DelegateCur,
            3 => Self::DelegatePrev,
            4 => Self::Fh,
            5 => Self::DelegCurFh,
            6 => Self::DelegPrevFh,
            other => Self::Unknown(other),
        }
    }

    /// Convert back to the raw u32 wire value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::Null => 0,
            Self::Previous => 1,
            Self::DelegateCur => 2,
            Self::DelegatePrev => 3,
            Self::Fh => 4,
            Self::DelegCurFh => 5,
            Self::DelegPrevFh => 6,
            Self::Unknown(v) => v,
        }
    }
}

impl Pack for OpenClaimType4 {
    fn packed_size(&self) -> usize {
        4
    }

    fn pack(&self, out: &mut impl Write) -> onc_xdr::Result<usize> {
        self.as_u32().pack(out)
    }
}

impl Unpack for OpenClaimType4 {
    fn unpack(input: &mut impl Read) -> onc_xdr::Result<(Self, usize)> {
        let (v, n) = u32::unpack(input)?;
        Ok((Self::from_u32(v), n))
    }
}

/// Byte-range lock type (RFC 7530 S16.10).
///
/// Note: wire values start at 1, not 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LockType4 {
    /// Shared (read) lock (RFC 7530 S16.10).  Wire value 1.
    ReadLt,
    /// Exclusive (write) lock (RFC 7530 S16.10).  Wire value 2.
    WriteLt,
    /// Blocking shared lock request (RFC 7530 S16.10).  Wire value 3.
    ReadwLt,
    /// Blocking exclusive lock request (RFC 7530 S16.10).  Wire value 4.
    WritewLt,
    /// Unrecognized lock type from the wire.
    Unknown(u32),
}

impl LockType4 {
    /// Decode a u32 from the wire into a known variant or `Unknown`.
    #[must_use]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::ReadLt,
            2 => Self::WriteLt,
            3 => Self::ReadwLt,
            4 => Self::WritewLt,
            other => Self::Unknown(other),
        }
    }

    /// Convert back to the raw u32 wire value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::ReadLt => 1,
            Self::WriteLt => 2,
            Self::ReadwLt => 3,
            Self::WritewLt => 4,
            Self::Unknown(v) => v,
        }
    }
}

impl Pack for LockType4 {
    fn packed_size(&self) -> usize {
        4
    }

    fn pack(&self, out: &mut impl Write) -> onc_xdr::Result<usize> {
        self.as_u32().pack(out)
    }
}

impl Unpack for LockType4 {
    fn unpack(input: &mut impl Read) -> onc_xdr::Result<(Self, usize)> {
        let (v, n) = u32::unpack(input)?;
        Ok((Self::from_u32(v), n))
    }
}

// --- Basic types shared by all minor versions ---

/// A verifier (`verifier4`, RFC 7530 sec. 2.2): eight opaque bytes that
/// change when whatever they stand for changes.
pub type Verifier4 = [u8; NFS4_VERIFIER_SIZE];

/// A time (`nfstime4`, RFC 7530 sec. 2.2): seconds and nanoseconds since
/// 1970-01-01 00:00 UTC.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NfsTime4 {
    /// Seconds; negative for times before 1970.
    pub seconds: i64,
    /// Nanoseconds within the second, 0 to 999,999,999.
    pub nseconds: u32,
}

impl NfsTime4 {
    /// A time from its two parts.
    #[must_use]
    pub const fn new(seconds: i64, nseconds: u32) -> Self {
        Self { seconds, nseconds }
    }
}

impl From<(i64, u32)> for NfsTime4 {
    fn from((seconds, nseconds): (i64, u32)) -> Self {
        Self { seconds, nseconds }
    }
}

impl From<NfsTime4> for (i64, u32) {
    fn from(t: NfsTime4) -> Self {
        (t.seconds, t.nseconds)
    }
}

impl XdrEncode for NfsTime4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.i64(self.seconds);
        e.u32(self.nseconds);
    }
}

impl XdrDecode for NfsTime4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { seconds: d.i64()?, nseconds: d.u32()? })
    }
}

impl_pack!(NfsTime4);
impl_unpack!(NfsTime4);

/// A transport address (`netaddr4`, RFC 7530 sec. 2.2; `clientaddr4` is
/// the same type).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Netaddr4 {
    /// Network identifier, such as `tcp` or `tcp6` (RFC 5665 sec. 5).
    pub netid: String,
    /// Universal address: `h1.h2.h3.h4.p1.p2` for IPv4, where the port is
    /// `p1 * 256 + p2`.
    pub addr: String,
}

impl Netaddr4 {
    /// The universal address of a socket address: its `netid` (`tcp` / `tcp6`)
    /// and the dotted host with the port as two more decimal bytes
    /// (RFC 5665 sec. 5.2.3.3 and 5.2.3.4).
    #[must_use]
    pub fn from_socket_addr(addr: std::net::SocketAddr) -> Self {
        let netid = match addr {
            std::net::SocketAddr::V4(_) => "tcp",
            std::net::SocketAddr::V6(_) => "tcp6",
        };
        Self::from_socket_addr_with_netid(addr, netid)
    }

    /// The universal address of a socket address under an explicit `netid`
    /// (for example `"tcp"`, `"tcp6"`, `"udp"`, `"udp6"`, `"rdma"`, `"rdma6"`
    /// per RFC 5665 sec. 5 and RFC 8587 sec. 5.2.3).
    #[must_use]
    pub fn from_socket_addr_with_netid(addr: std::net::SocketAddr, netid: &str) -> Self {
        let (hi, lo) = (addr.port() >> 8, addr.port() & 0xff);
        Self { netid: netid.to_owned(), addr: format!("{}.{hi}.{lo}", addr.ip()) }
    }

    /// The socket address this universal address names, when its `netid`
    /// is an IP transport matching the address family and the universal
    /// address is well formed (RFC 5665 sec. 5.2.3.3-5.2.3.4).
    #[must_use]
    pub fn to_socket_addr(&self) -> Option<std::net::SocketAddr> {
        let expect_v6 = match self.netid.as_str() {
            "tcp" | "udp" | "rdma" => false,
            "tcp6" | "udp6" | "rdma6" => true,
            _ => return None,
        };
        // The last two dot-separated fields are the port; what precedes
        // them is the host, which for IPv6 has colons, not dots.
        let (rest, lo) = self.addr.rsplit_once('.')?;
        let (host, hi) = rest.rsplit_once('.')?;
        let (hi, lo) = (hi.parse::<u8>().ok()?, lo.parse::<u8>().ok()?);
        let ip = host.parse::<std::net::IpAddr>().ok()?;
        if ip.is_ipv6() != expect_v6 {
            return None;
        }
        Some(std::net::SocketAddr::new(ip, (u16::from(hi) << 8) | u16::from(lo)))
    }
}

impl XdrEncode for Netaddr4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.string(&self.netid);
        e.string(&self.addr);
    }
}

impl XdrDecode for Netaddr4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { netid: d.string()?, addr: d.string()? })
    }
}

impl_pack!(Netaddr4);
impl_unpack!(Netaddr4);

/// The lock that stopped a LOCK or LOCKT (`LOCK4denied`, RFC 7530
/// sec. 16.10), returned with `NFS4ERR_DENIED`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockDenied4 {
    /// First byte of the conflicting lock.
    pub offset: u64,
    /// Its length; `u64::MAX` means to the end of the file.
    pub length: u64,
    /// Its type.
    pub locktype: LockType4,
    /// Who holds it.
    pub owner: LockOwner4,
}

impl XdrDecode for LockDenied4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { offset: d.u64()?, length: d.u64()?, locktype: LockType4::from_u32(d.u32()?), owner: d.get()? })
    }
}

// --- Phase 2 compound types ---

/// NFSv4 stateid (RFC 7530 S2.2.16).
///
/// A stateid identifies a set of locks held by a particular client on a file.
/// The seqid field is incremented on each state-changing operation; the other
/// field is an opaque server-generated 12-byte identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Stateid4 {
    /// Monotonically increasing sequence number for this state.
    pub seqid: u32,
    /// Server-generated opaque identifier (RFC 7530 S2.2.16).
    pub other: [u8; NFS4_OTHER_SIZE],
}

impl Stateid4 {
    /// Anonymous stateid: seqid=0, other=all-zeros (RFC 7530 S9.1.4.3).
    ///
    /// Used for READ/WRITE without a prior OPEN when the server permits it
    /// (e.g., AUTH_SYS with no mandatory locking), and for reporting layout
    /// errors after an MDS restart (RFC 9737 sec. 2).
    pub const ANONYMOUS: Self = Self { seqid: 0, other: [0; NFS4_OTHER_SIZE] };

    /// Read-bypass stateid: seqid=0xFFFFFFFF, other=all-0xFF (RFC 7530 S9.1.4.3).
    ///
    /// Bypasses any share reservations or locks for READ operations. Useful
    /// for security probes that need to read data regardless of open state.
    pub const READ_BYPASS: Self = Self { seqid: 0xFFFF_FFFF, other: [0xFF; NFS4_OTHER_SIZE] };

    /// Current stateid: seqid=1, other=all-zeros (RFC 8881 S8.2.3, S16.2.3.1.2).
    ///
    /// Refers to the stateid produced by an earlier operation in the same
    /// NFSv4.1+ COMPOUND (e.g., `OPEN` followed by `READ` or `LAYOUTGET`).
    pub const CURRENT: Self = Self { seqid: 1, other: [0; NFS4_OTHER_SIZE] };

    /// Invalid stateid: seqid=0xFFFFFFFF, other=all-zeros (RFC 8881 S8.2.3).
    ///
    /// Reserved by the protocol as a stateid that is never valid.
    pub const INVALID: Self = Self { seqid: 0xFFFF_FFFF, other: [0; NFS4_OTHER_SIZE] };

    /// True when this is the anonymous special stateid.
    #[must_use]
    pub const fn is_anonymous(self) -> bool {
        self.seqid == 0 && self.other_is_zero()
    }

    /// True when this is the read-bypass special stateid.
    #[must_use]
    pub const fn is_read_bypass(self) -> bool {
        self.seqid == 0xFFFF_FFFF && self.other_is_ones()
    }

    /// True when this is the NFSv4.1+ current stateid.
    #[must_use]
    pub const fn is_current(self) -> bool {
        self.seqid == 1 && self.other_is_zero()
    }

    /// True when `other` is all zeros or all `0xFF`, which RFC 7530 S9.1.4.3
    /// and RFC 8881 S8.2.3 reserve exclusively for special stateids.
    #[must_use]
    pub const fn is_special(self) -> bool {
        self.other_is_zero() || self.other_is_ones()
    }

    const fn other_is_zero(self) -> bool {
        matches!(self.other, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    }

    const fn other_is_ones(self) -> bool {
        matches!(self.other, [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    }

    /// Copy of this stateid with `seqid = 0` (RFC 8881 S8.2.2, S13.9.1).
    ///
    /// In NFSv4.1+, sending `seqid = 0` on a non-layout stateid tells the
    /// server to accept the most recent sequence for `other`, and is required
    /// when presenting an open/delegation/lock stateid to a pNFS data server.
    #[must_use]
    pub const fn with_zero_seqid(self) -> Self {
        Self { seqid: 0, other: self.other }
    }

    /// Compare two non-zero stateid sequence numbers modulo 2^32 with wraparound
    /// from `u32::MAX` to `1` (RFC 7530 S9.1.3 & S9.1.4.2; RFC 8881 S12.5.5.2.1.4).
    ///
    /// Returns `Ordering::Less` when `a` precedes `b` within half the sequence
    /// space (`(b - a) < 2^31`).
    #[must_use]
    pub const fn cmp_seqid(a: u32, b: u32) -> std::cmp::Ordering {
        if a == b {
            std::cmp::Ordering::Equal
        } else if b.wrapping_sub(a) < 0x8000_0000 {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Greater
        }
    }

    /// The next non-zero stateid seqid after `seqid`, wrapping `u32::MAX` to `1`
    /// (RFC 7530 S9.1.3, RFC 8881 S12.5.5.2.1.4).
    #[must_use]
    pub const fn next_seqid(seqid: u32) -> u32 {
        if seqid == u32::MAX { 1 } else { seqid + 1 }
    }

    /// Convert to raw 16-byte representation (4-byte seqid BE + 12-byte other).
    #[must_use]
    pub fn to_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..4].copy_from_slice(&self.seqid.to_be_bytes());
        out[4..].copy_from_slice(&self.other);
        out
    }

    /// Parse from raw 16-byte representation (4-byte seqid BE + 12-byte other).
    #[must_use]
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        let seqid = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let mut other = [0u8; NFS4_OTHER_SIZE];
        other.copy_from_slice(&bytes[4..]);
        Self { seqid, other }
    }
}

impl Pack for Stateid4 {
    fn packed_size(&self) -> usize {
        16
    }

    fn pack(&self, out: &mut impl Write) -> onc_xdr::Result<usize> {
        out.write_all(&self.seqid.to_be_bytes()).map_err(onc_xdr::Error::Io)?;
        out.write_all(&self.other).map_err(onc_xdr::Error::Io)?;
        Ok(16)
    }
}

impl Unpack for Stateid4 {
    fn unpack(input: &mut impl Read) -> onc_xdr::Result<(Self, usize)> {
        let mut buf = [0u8; 16];
        input.read_exact(&mut buf).map_err(onc_xdr::Error::Io)?;
        Ok((Self::from_bytes(buf), 16))
    }
}

impl From<[u8; 16]> for Stateid4 {
    fn from(bytes: [u8; 16]) -> Self {
        Self::from_bytes(bytes)
    }
}

impl From<Stateid4> for [u8; 16] {
    fn from(s: Stateid4) -> Self {
        s.to_bytes()
    }
}

/// Change information returned by directory-mutating ops (RFC 7530 S2.2.9).
///
/// Contains the change attribute before and after the operation, plus a flag
/// indicating whether the before/after values were obtained atomically.
/// Response-only type -- never sent by the client.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChangeInfo4 {
    /// True if `before` and `after` were captured atomically (RFC 7530 S2.2.9).
    pub atomic: bool,
    /// Change attribute value before the operation.
    pub before: u64,
    /// Change attribute value after the operation.
    pub after: u64,
}

impl Unpack for ChangeInfo4 {
    fn unpack(input: &mut impl Read) -> onc_xdr::Result<(Self, usize)> {
        let (raw, mut n) = u32::unpack(input)?;
        let atomic = raw != 0;
        let (before, bn) = u64::unpack(input)?;
        n += bn;
        let (after, an) = u64::unpack(input)?;
        n += an;
        Ok((Self { atomic, before, after }, n))
    }
}

/// File type enum (RFC 7530 S5.8.1.2).
///
/// Encodes the `nfs_ftype4` value from GETATTR results. Named-attribute
/// types (8, 9) are NFSv4-specific; everything else mirrors Unix types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfsFtype4 {
    /// Regular file (RFC 7530 S5.8.1.2).  Wire value 1.
    Reg,
    /// Directory (RFC 7530 S5.8.1.2).  Wire value 2.
    Dir,
    /// Block device (RFC 7530 S5.8.1.2).  Wire value 3.
    Blk,
    /// Character device (RFC 7530 S5.8.1.2).  Wire value 4.
    Chr,
    /// Symbolic link (RFC 7530 S5.8.1.2).  Wire value 5.
    Lnk,
    /// Socket (RFC 7530 S5.8.1.2).  Wire value 6.
    Sock,
    /// Named pipe / FIFO (RFC 7530 S5.8.1.2).  Wire value 7.
    Fifo,
    /// Named-attribute directory (RFC 7530 S5.8.1.2).  Wire value 8.
    AttrDir,
    /// Named attribute (RFC 7530 S5.8.1.2).  Wire value 9.
    NamedAttr,
    /// Unrecognized file type from the wire.
    Unknown(u32),
}

impl NfsFtype4 {
    /// Decode a u32 from the wire into a known variant or `Unknown`.
    #[must_use]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::Reg,
            2 => Self::Dir,
            3 => Self::Blk,
            4 => Self::Chr,
            5 => Self::Lnk,
            6 => Self::Sock,
            7 => Self::Fifo,
            8 => Self::AttrDir,
            9 => Self::NamedAttr,
            other => Self::Unknown(other),
        }
    }

    /// Convert back to the raw u32 wire value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::Reg => 1,
            Self::Dir => 2,
            Self::Blk => 3,
            Self::Chr => 4,
            Self::Lnk => 5,
            Self::Sock => 6,
            Self::Fifo => 7,
            Self::AttrDir => 8,
            Self::NamedAttr => 9,
            Self::Unknown(v) => v,
        }
    }
}

impl Pack for NfsFtype4 {
    fn packed_size(&self) -> usize {
        4
    }

    fn pack(&self, out: &mut impl Write) -> onc_xdr::Result<usize> {
        self.as_u32().pack(out)
    }
}

impl Unpack for NfsFtype4 {
    fn unpack(input: &mut impl Read) -> onc_xdr::Result<(Self, usize)> {
        let (v, n) = u32::unpack(input)?;
        Ok((Self::from_u32(v), n))
    }
}

impl core::fmt::Display for NfsFtype4 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Reg => f.write_str("NF4REG"),
            Self::Dir => f.write_str("NF4DIR"),
            Self::Blk => f.write_str("NF4BLK"),
            Self::Chr => f.write_str("NF4CHR"),
            Self::Lnk => f.write_str("NF4LNK"),
            Self::Sock => f.write_str("NF4SOCK"),
            Self::Fifo => f.write_str("NF4FIFO"),
            Self::AttrDir => f.write_str("NF4ATTRDIR"),
            Self::NamedAttr => f.write_str("NF4NAMEDATTR"),
            Self::Unknown(v) => write!(f, "NF4UNKNOWN({v})"),
        }
    }
}

/// Open-owner identifier (RFC 7530 S2.2.13).
///
/// Binds a client ID and an opaque owner value to an open-state sequence.
/// The owner field is typically a per-process or per-thread identifier
/// chosen by the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenOwner4 {
    /// Client ID from SETCLIENTID (RFC 7530 S16.33).
    pub clientid: u64,
    /// Opaque owner value (per-process/thread identity).
    pub owner: Vec<u8>,
}

impl Pack for OpenOwner4 {
    fn packed_size(&self) -> usize {
        8 + opaque_packed_size(&self.owner)
    }

    fn pack(&self, out: &mut impl Write) -> onc_xdr::Result<usize> {
        let mut n = self.clientid.pack(out)?;
        n += pack_opaque(&self.owner, out)?;
        Ok(n)
    }
}

impl Unpack for OpenOwner4 {
    fn unpack(input: &mut impl Read) -> onc_xdr::Result<(Self, usize)> {
        let (clientid, mut n) = u64::unpack(input)?;
        let (owner_opaque, on) = Opaque::unpack(input)?;
        n += on;
        Ok((Self { clientid, owner: owner_opaque.into_owned() }, n))
    }
}

/// Lock-owner identifier (RFC 7530 S2.2.14).
///
/// Same wire format as `OpenOwner4` but semantically distinct: identifies
/// the entity holding byte-range locks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockOwner4 {
    /// Client ID from SETCLIENTID (RFC 7530 S16.33).
    pub clientid: u64,
    /// Opaque owner value.
    pub owner: Vec<u8>,
}

impl Pack for LockOwner4 {
    fn packed_size(&self) -> usize {
        8 + opaque_packed_size(&self.owner)
    }

    fn pack(&self, out: &mut impl Write) -> onc_xdr::Result<usize> {
        let mut n = self.clientid.pack(out)?;
        n += pack_opaque(&self.owner, out)?;
        Ok(n)
    }
}

impl Unpack for LockOwner4 {
    fn unpack(input: &mut impl Read) -> onc_xdr::Result<(Self, usize)> {
        let (clientid, mut n) = u64::unpack(input)?;
        let (owner_opaque, on) = Opaque::unpack(input)?;
        n += on;
        Ok((Self { clientid, owner: owner_opaque.into_owned() }, n))
    }
}

/// NFSv4 ACE entry (RFC 7530 S6.2.1).
///
/// Represents one Access Control Entry in an NFSv4 ACL attribute.
/// The `who` field is a UTF-8 name string (user\@domain or group\@domain).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NfsAce4 {
    /// ACE type: ALLOW (0), DENY (1), AUDIT (2), ALARM (3) per RFC 7530 S6.2.1.1.
    pub ace_type: u32,
    /// ACE flags (inheritance, identifier group, etc.) per RFC 7530 S6.2.1.4.
    pub flag: u32,
    /// Bitmask of operations this ACE applies to (RFC 7530 S6.2.1.3).
    pub access_mask: u32,
    /// Principal name in "user\@domain" or "group\@domain" form (RFC 7530 S6.2.1.5).
    pub who: String,
}

impl Pack for NfsAce4 {
    fn packed_size(&self) -> usize {
        4 + 4 + 4 + onc_xdr::string_packed_size(&self.who)
    }

    fn pack(&self, out: &mut impl Write) -> onc_xdr::Result<usize> {
        let mut n = self.ace_type.pack(out)?;
        n += self.flag.pack(out)?;
        n += self.access_mask.pack(out)?;
        n += onc_xdr::pack_string(&self.who, out)?;
        Ok(n)
    }
}

impl Unpack for NfsAce4 {
    fn unpack(input: &mut impl Read) -> onc_xdr::Result<(Self, usize)> {
        let (ace_type, mut n) = u32::unpack(input)?;
        let (flag, fn_) = u32::unpack(input)?;
        n += fn_;
        let (access_mask, an) = u32::unpack(input)?;
        n += an;
        let (who, wn) = onc_xdr::unpack_string(input)?;
        n += wn;
        Ok((Self { ace_type, flag, access_mask, who }, n))
    }
}

// --- Phase 2b compound types ---

/// Discriminated union for the CREATE operation's object type (RFC 7530 S16.4).
///
/// Encodes the `ftype4` discriminant followed by variant-specific data.
/// Only non-regular file types are representable; regular files are created
/// via OPEN, not CREATE.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CreateType4 {
    /// Directory (ftype4 = NF4DIR = 2).
    Dir,
    /// Block device with major/minor numbers (ftype4 = NF4BLK = 3).
    Blk {
        /// Major device number.
        specdata1: u32,
        /// Minor device number.
        specdata2: u32,
    },
    /// Character device with major/minor numbers (ftype4 = NF4CHR = 4).
    Chr {
        /// Major device number.
        specdata1: u32,
        /// Minor device number.
        specdata2: u32,
    },
    /// Symbolic link and its target (ftype4 = NF4LNK = 5).
    ///
    /// The target is bytes: `linktext4` is `opaque<>` (RFC 7530 sec. 2.1),
    /// and a server must treat a link's contents as opaque data, which need
    /// not be UTF-8 (sec. 12.4).
    Lnk(Vec<u8>),
    /// Socket (ftype4 = NF4SOCK = 6).
    Sock,
    /// FIFO / named pipe (ftype4 = NF4FIFO = 7).
    Fifo,
    /// Any other `nfs_ftype4` discriminant (default void arm in `createtype4`,
    /// RFC 7531 p. 18; conforming servers answer `NFS4ERR_BADTYPE`).
    Other(u32),
}

impl Pack for CreateType4 {
    fn packed_size(&self) -> usize {
        4 + match self {
            Self::Dir | Self::Sock | Self::Fifo | Self::Other(_) => 0,
            Self::Blk { .. } | Self::Chr { .. } => 8,
            Self::Lnk(target) => opaque_packed_size(target),
        }
    }

    fn pack(&self, out: &mut impl Write) -> onc_xdr::Result<usize> {
        let (disc, extra): (u32, usize) = match self {
            Self::Dir => (2, 0),
            Self::Blk { specdata1, specdata2 } => {
                let n = 3u32.pack(out)?;
                let n2 = specdata1.pack(out)?;
                let n3 = specdata2.pack(out)?;
                return Ok(n + n2 + n3);
            },
            Self::Chr { specdata1, specdata2 } => {
                let n = 4u32.pack(out)?;
                let n2 = specdata1.pack(out)?;
                let n3 = specdata2.pack(out)?;
                return Ok(n + n2 + n3);
            },
            Self::Lnk(target) => {
                let n = 5u32.pack(out)?;
                let n2 = pack_opaque(target, out)?;
                return Ok(n + n2);
            },
            Self::Sock => (6, 0),
            Self::Fifo => (7, 0),
            Self::Other(v) => (*v, 0),
        };
        let n = disc.pack(out)?;
        Ok(n + extra)
    }
}

/// Locker argument for the LOCK operation (RFC 7530 S16.10).
///
/// Discriminated by `new_lock_owner`: TRUE (1) for a first-time lock
/// request that carries the open stateid and a new lock-owner identity,
/// FALSE (0) for subsequent requests on an existing lock stateid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Locker4 {
    /// First lock request: references the open stateid and provides a new lock-owner.
    NewLockOwner {
        /// Sequence number for the open stateid.
        open_seqid: u32,
        /// Open stateid from which the lock derives.
        open_stateid: Stateid4,
        /// Initial sequence number for the new lock-owner.
        lock_seqid: u32,
        /// Identity of the lock-owner being created.
        lock_owner: LockOwner4,
    },
    /// Subsequent lock request on an already-established lock stateid.
    ExistLockOwner {
        /// Existing lock stateid to extend.
        lock_stateid: Stateid4,
        /// Next sequence number for this lock-owner.
        lock_seqid: u32,
    },
}

impl Pack for Locker4 {
    fn packed_size(&self) -> usize {
        4 + match self {
            Self::NewLockOwner { open_stateid, lock_owner, .. } => 4 + open_stateid.packed_size() + 4 + lock_owner.packed_size(),
            Self::ExistLockOwner { lock_stateid, .. } => lock_stateid.packed_size() + 4,
        }
    }

    fn pack(&self, out: &mut impl Write) -> onc_xdr::Result<usize> {
        match self {
            Self::NewLockOwner { open_seqid, open_stateid, lock_seqid, lock_owner } => {
                let mut n = 1u32.pack(out)?; // TRUE
                n += open_seqid.pack(out)?;
                n += open_stateid.pack(out)?;
                n += lock_seqid.pack(out)?;
                n += lock_owner.pack(out)?;
                Ok(n)
            },
            Self::ExistLockOwner { lock_stateid, lock_seqid } => {
                let mut n = 0u32.pack(out)?; // FALSE
                n += lock_stateid.pack(out)?;
                n += lock_seqid.pack(out)?;
                Ok(n)
            },
        }
    }
}

/// Claim argument for the OPEN operation (`open_claim4`, RFC 7530
/// sec. 16.16, RFC 8881 sec. 18.16).
///
/// Says which file to open and by what right. The first four name the file
/// relative to a directory in the current filehandle; the last three, new in
/// NFSv4.1, open the current filehandle itself.
///
/// A file name is a `component4`, held as the bytes that go on the wire: it
/// need not be UTF-8 (RFC 7530 sec. 12.4, sec. 12.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenClaim4 {
    /// Open by name in the current directory (`CLAIM_NULL`, 0).
    Null(Vec<u8>),
    /// Reclaim an open held before the server restarted; the current
    /// filehandle is the file (`CLAIM_PREVIOUS`, 1).
    Previous(OpenDelegationType4),
    /// Open by name under a delegation the client holds
    /// (`CLAIM_DELEGATE_CUR`, 2).
    DelegateCur {
        /// The delegation's stateid.
        delegate_stateid: Stateid4,
        /// Name of the file in the current directory.
        file: Vec<u8>,
    },
    /// Open by name under a delegation held before the client restarted
    /// (`CLAIM_DELEGATE_PREV`, 3).
    DelegatePrev(Vec<u8>),
    /// Open the current filehandle (`CLAIM_FH`, 4).
    Fh,
    /// Open the current filehandle under a delegation the client holds
    /// (`CLAIM_DELEG_CUR_FH`, 5).
    DelegCurFh(Stateid4),
    /// Open the current filehandle under a delegation held before the client
    /// restarted (`CLAIM_DELEG_PREV_FH`, 6).
    DelegPrevFh,
}

impl OpenClaim4 {
    /// The claim's discriminant.
    #[must_use]
    pub const fn claim_type(&self) -> OpenClaimType4 {
        match self {
            Self::Null(_) => OpenClaimType4::Null,
            Self::Previous(_) => OpenClaimType4::Previous,
            Self::DelegateCur { .. } => OpenClaimType4::DelegateCur,
            Self::DelegatePrev(_) => OpenClaimType4::DelegatePrev,
            Self::Fh => OpenClaimType4::Fh,
            Self::DelegCurFh(_) => OpenClaimType4::DelegCurFh,
            Self::DelegPrevFh => OpenClaimType4::DelegPrevFh,
        }
    }

    /// Whether the claim opens the current filehandle itself. The others
    /// name a file in the directory the current filehandle holds.
    #[must_use]
    pub const fn is_by_filehandle(&self) -> bool {
        matches!(self, Self::Previous(_) | Self::Fh | Self::DelegCurFh(_) | Self::DelegPrevFh)
    }
}

impl XdrEncode for OpenClaim4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.claim_type().as_u32());
        match self {
            Self::Null(file) | Self::DelegatePrev(file) => {
                e.opaque(file);
            },
            Self::Previous(kind) => {
                e.u32(kind.as_u32());
            },
            Self::DelegateCur { delegate_stateid, file } => {
                e.stateid(delegate_stateid);
                e.opaque(file);
            },
            Self::DelegCurFh(stateid) => {
                e.stateid(stateid);
            },
            Self::Fh | Self::DelegPrevFh => {},
        }
    }
}

impl_pack!(OpenClaim4);

/// How OPEN creates a file (`createhow4`, RFC 7530 sec. 16.16, RFC 8881
/// sec. 18.16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreateHow4 {
    /// Create the file, or open it if it exists (`UNCHECKED4`, 0). The
    /// attributes apply to a new file; on an existing one only a size of
    /// zero takes effect, truncating it.
    Unchecked(Fattr4),
    /// Create the file; fail with `NFS4ERR_EXIST` if it exists
    /// (`GUARDED4`, 1).
    Guarded(Fattr4),
    /// Create the file exclusively, identified by a verifier so a retried
    /// request recognises its own file (`EXCLUSIVE4`, 2). Carries no
    /// attributes. Deprecated in NFSv4.1 in favour of `Exclusive41`.
    Exclusive(Verifier4),
    /// Exclusive create that also sets attributes (`EXCLUSIVE4_1`, 3). The
    /// attributes must be ones the server lists in `suppattr_exclcreat`.
    Exclusive41 {
        /// The create verifier.
        verifier: Verifier4,
        /// Attributes for the new file.
        attrs: Fattr4,
    },
}

impl CreateHow4 {
    /// The mode this create uses.
    #[must_use]
    pub const fn mode(&self) -> CreateMode4 {
        match self {
            Self::Unchecked(_) => CreateMode4::Unchecked,
            Self::Guarded(_) => CreateMode4::Guarded,
            Self::Exclusive(_) => CreateMode4::Exclusive,
            Self::Exclusive41 { .. } => CreateMode4::Exclusive41,
        }
    }
}

impl XdrEncode for CreateHow4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.mode().as_u32());
        match self {
            Self::Unchecked(attrs) | Self::Guarded(attrs) => {
                e.put(attrs);
            },
            Self::Exclusive(verifier) => {
                e.fixed(verifier);
            },
            Self::Exclusive41 { verifier, attrs } => {
                e.fixed(verifier);
                e.put(attrs);
            },
        }
    }
}

/// Whether OPEN may create the file (`openflag4`, RFC 7530 sec. 16.16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenFlag4 {
    /// The file must exist (`OPEN4_NOCREATE`, 0).
    NoCreate,
    /// Create the file as described (`OPEN4_CREATE`, 1).
    Create(CreateHow4),
}

impl XdrEncode for OpenFlag4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        match self {
            Self::NoCreate => {
                e.u32(0);
            },
            Self::Create(how) => {
                e.u32(1);
                e.enc(how);
            },
        }
    }
}

impl_pack!(OpenFlag4);

/// Wire-level fattr4 container (RFC 7530 S2.2.8).
///
/// Carries a bitmap indicating which attributes are present, and the XDR-encoded
/// values of those attributes packed end-to-end in `attrvals`. Decoding the
/// individual values requires walking the bitmap and unpacking in attribute-number
/// order -- `decode_fattr4()` does that for GETATTR and READDIR results,
/// producing [`Fattr4Decoded`]; this type handles the wire framing only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fattr4 {
    /// Bitmap indicating which attributes are present in `attrvals`.
    pub bitmap: AttrRequest,
    /// XDR-encoded attribute values, packed end-to-end in bitmap order.
    pub attrvals: Vec<u8>,
}

impl Pack for Fattr4 {
    fn packed_size(&self) -> usize {
        self.bitmap.packed_size() + opaque_packed_size(&self.attrvals)
    }

    fn pack(&self, out: &mut impl Write) -> onc_xdr::Result<usize> {
        let mut n = self.bitmap.pack(out)?;
        n += pack_opaque(&self.attrvals, out)?;
        Ok(n)
    }
}

impl Unpack for Fattr4 {
    fn unpack(input: &mut impl Read) -> onc_xdr::Result<(Self, usize)> {
        let (bitmap, mut n) = AttrRequest::unpack(input)?;
        let (opaque, on) = Opaque::unpack(input)?;
        n += on;
        Ok((Self { bitmap, attrvals: opaque.into_owned() }, n))
    }
}

// --- AttrRequest ---

/// Bitmap of requested NFSv4 attributes (RFC 7530 S5.6).
///
/// Attributes are addressed by bit position across a variable-length word array.
/// Word 0 covers attributes 0-31 (every REQUIRED attribute plus the first
/// RECOMMENDED ones), word 1 covers 32-63, word 2 covers 64-95.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttrRequest {
    /// Attribute bitmap words (XDR array of `uint32_t`).
    pub words: Vec<u32>,
}

impl Default for AttrRequest {
    fn default() -> Self {
        Self::empty()
    }
}

impl AttrRequest {
    /// Request no attributes  --  used when we only want the file handle.
    #[must_use]
    pub fn empty() -> Self {
        Self { words: vec![0, 0] }
    }

    /// Request just fsid (bit 8 in word 0, RFC 7530 S5.8.1.9).
    #[must_use]
    pub fn fsid_only() -> Self {
        // FATTR4_FSID = 8 -> word 0, bit 8
        Self { words: vec![1 << 8, 0] }
    }

    /// Request the `SEC_LABEL` attribute (attribute 80, RFC 7862 S12.2.4).
    ///
    /// Produces a bitmap with only bit 80 set (word 2, bit 16). The response
    /// contains a `SecLabel4` value when the server supports labeled NFS.
    #[must_use]
    pub fn sec_label() -> Self {
        // Attribute 80 sits in word 2 (80 / 32 = 2), bit 16 (80 % 32 = 16).
        Self { words: vec![0, 0, 1 << 16] }
    }

    /// Request just the ACL attribute (bit 12 in word 0, RFC 7530 S6.2.1).
    #[must_use]
    pub fn acl_only() -> Self {
        Self { words: vec![1 << 12, 0] }
    }

    /// Request just `fs_locations` (bit 24 in word 0, RFC 7530 S5.8.2.10).
    #[must_use]
    pub fn fs_locations_only() -> Self {
        Self { words: vec![1 << 24, 0] }
    }

    /// Request the server's transfer limits: maxread (attr 30) and maxwrite
    /// (attr 31), word 0 bits 30 and 31 (RFC 7530 S5.8.2.16-17).
    #[must_use]
    pub fn transfer_limits() -> Self {
        Self { words: vec![(1 << 30) | (1 << 31), 0] }
    }

    /// Request the standard set of file attributes for shell display.
    ///
    /// Includes type, change, size, fsid, fileid (word 0) and mode,
    /// numlinks, owner, `owner_group`, `time_access`, `time_metadata`,
    /// `time_modify` (word 1).  This matches what `ls -la` needs.
    #[must_use]
    pub fn shell_attrs() -> Self {
        // Word 0: type(1) | change(3) | size(4) | fsid(8) | fileid(20)
        let w0: u32 = (1 << 1) | (1 << 3) | (1 << 4) | (1 << 8) | (1 << 20);
        // Word 1: mode(bit 1, attr 33) | numlinks(bit 3, attr 35) |
        //   owner(bit 4, attr 36) | owner_group(bit 5, attr 37) |
        //   rawdev(bit 9, attr 41) |
        //   time_access(bit 15, attr 47) | time_metadata(bit 20, attr 52) |
        //   time_modify(bit 21, attr 53)
        let w1: u32 = (1 << 1) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 9) | (1 << 15) | (1 << 20) | (1 << 21);
        Self { words: vec![w0, w1] }
    }

    /// Request shell attrs plus filehandle for READDIR (avoids per-entry LOOKUP).
    ///
    /// Adds `FATTR4_FILEHANDLE` (word 0 bit 19) so READDIR entries carry their
    /// file handles inline, eliminating the need for a separate LOOKUP per entry.
    #[must_use]
    #[expect(clippy::indexing_slicing, reason = "shell_attrs() always returns exactly 2 words")]
    pub fn shell_attrs_with_fh() -> Self {
        let mut ar = Self::shell_attrs();
        // FATTR4_FILEHANDLE (attr 19, word 0 bit 19)
        ar.words[0] |= 1 << 19;
        ar
    }
}

impl Pack for AttrRequest {
    fn packed_size(&self) -> usize {
        // XDR array: 4-byte count + 4 bytes per word
        4 + self.words.len() * 4
    }

    fn pack(&self, out: &mut impl Write) -> onc_xdr::Result<usize> {
        let count = u32::try_from(self.words.len()).map_err(|_| onc_xdr::Error::ObjectTooLarge(self.words.len()))?;
        let mut n = count.pack(out)?;
        for &w in &self.words {
            n += w.pack(out)?;
        }
        Ok(n)
    }
}

impl Unpack for AttrRequest {
    fn unpack(input: &mut impl Read) -> onc_xdr::Result<(Self, usize)> {
        let (count, mut n) = u32::unpack(input)?;
        // Clamp the speculative reservation: `count` is attacker-controlled.
        let mut words = onc_xdr::vec_with_capacity(count as usize);
        for _ in 0..count {
            let (w, wn) = u32::unpack(input)?;
            words.push(w);
            n += wn;
        }
        Ok((Self { words }, n))
    }
}

// --- Attribute value types kept here for the path they have always had ---

/// Pathname component sequence (`pathname4`, RFC 7530 sec. 2.1).
///
/// Each component is a `component4`, so it is held as the bytes the server
/// sent: a path on another server is made of that server's names, which
/// need not be UTF-8 (RFC 7530 sec. 12.8).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fs4Pathname(pub Vec<Vec<u8>>);

/// One place a file system can be found (`fs_location4`, RFC 7530
/// sec. 2.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fs4Location {
    /// Server hostnames or addresses for this location.
    pub servers: Vec<String>,
    /// Root path on the target server.
    pub rootpath: Fs4Pathname,
}

/// The `fs_locations` attribute (`fs_locations4`, RFC 7530 sec. 5.8.2.10,
/// sec. 8.8).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fs4Locations {
    /// Root of the file system on the current server.
    pub fs_root: Fs4Pathname,
    /// Alternative server locations for this file system.
    pub locations: Vec<Fs4Location>,
}

impl Fs4Locations {
    /// Translate a path on the current server (`path`) to the corresponding
    /// path on `location` by replacing the `fs_root` prefix with
    /// `location.rootpath` (RFC 7530 sec. 8.8).
    ///
    /// Components are compared and returned as bytes, the octet-by-octet
    /// comparison RFC 7530 sec. 12.8 asks of a server that does not
    /// interpret names; `path` may be `&[&str]` or a slice of byte strings.
    /// Returns `None` if `path` does not start with `self.fs_root`.
    #[must_use]
    pub fn translate_path(&self, path: &[impl AsRef<[u8]>], location: &Fs4Location) -> Option<Vec<Vec<u8>>> {
        if path.len() < self.fs_root.0.len() {
            return None;
        }
        for (a, b) in path.iter().zip(&self.fs_root.0) {
            if a.as_ref() != b.as_slice() {
                return None;
            }
        }
        let mut out = location.rootpath.0.clone();
        out.extend(path.get(self.fs_root.0.len()..).unwrap_or_default().iter().map(|c| c.as_ref().to_vec()));
        Some(out)
    }

    /// Resolve `location.servers`, replacing any empty server string `""`
    /// with `current_server` per RFC 7530 sec. 8.8.
    #[must_use]
    pub fn resolved_servers<'a>(location: &'a Fs4Location, current_server: &'a str) -> Vec<&'a str> {
        location.servers.iter().map(|s| if s.is_empty() { current_server } else { s.as_str() }).collect()
    }
}

/// A mandatory access control label (`sec_label4`, RFC 7862 sec. 12.2.4):
/// the value of the `sec_label` attribute.
///
/// `label` is the raw context, such as `system_u:object_r:nfs_t:s0` under
/// SELinux.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecLabel4 {
    /// Label format specifier: which MAC model the label belongs to.
    pub lfs: u32,
    /// Policy identifier within that model.
    pub pi: u32,
    /// The label.
    pub label: Vec<u8>,
}

impl SecLabel4 {
    /// View the label bytes as UTF-8, trimming any trailing NUL byte (as Linux
    /// SELinux contexts commonly carry on the wire).
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        let trimmed = self.label.strip_suffix(&[0]).unwrap_or(&self.label);
        std::str::from_utf8(trimmed).ok()
    }
}

impl XdrEncode for SecLabel4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.lfs);
        e.u32(self.pi);
        e.opaque(&self.label);
    }
}

impl XdrDecode for SecLabel4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { lfs: d.u32()?, pi: d.u32()?, label: d.opaque()? })
    }
}

impl_pack!(SecLabel4);
impl_unpack!(SecLabel4);

/// One entry from a SECINFO / `SECINFO_NO_NAME` response (RFC 7530 S16.31).
///
/// Simple flavors (AUTH_NONE, AUTH_SYS, AUTH_DH) carry only the flavor number.
/// RPCSEC_GSS (flavor 6) additionally carries the GSS mechanism OID, QOP hint,
/// and service level (1=none/auth-only, 2=integrity, 3=privacy).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecInfoEntry {
    /// Auth flavor number (RFC 5531 S8.2).
    pub flavor: u32,
    /// GSS mechanism OID bytes (DER-encoded), when flavor == 6.
    pub gss_oid: Option<Vec<u8>>,
    /// Quality-of-protection hint, when flavor == 6 (usually 0 = default).
    pub gss_qop: Option<u32>,
    /// GSS service level, when flavor == 6. RFC 2203 S5.2.2:
    /// 1 = `rpc_gss_svc_none` (auth only, no per-message protection),
    /// 2 = `rpc_gss_svc_integrity` (MIC on every message),
    /// 3 = `rpc_gss_svc_privacy` (encrypted payload).
    pub gss_service: Option<u32>,
}

impl SecInfoEntry {
    /// The raw flavor number (convenience for callers that just need the u32).
    #[must_use]
    pub const fn flavor(&self) -> u32 {
        self.flavor
    }

    /// True when this entry uses `RPCSEC_GSS` with the Kerberos V5 mechanism
    /// OID (`1.2.840.113554.1.2.2`, RFC 7530 sec. 3.2.1.1).
    #[must_use]
    pub fn is_krb5_mech(&self) -> bool {
        self.flavor == RPCSEC_GSS
            && self.gss_oid.as_deref().is_some_and(|oid| {
                let value = match oid {
                    [0x06, len, rest @ ..] if usize::from(*len) == rest.len() => rest,
                    other => other,
                };
                value == KRB5_MECH_OID
            })
    }

    /// True when this entry is Kerberos V5 authentication-only (`krb5`,
    /// `RPC_GSS_SVC_NONE`).
    #[must_use]
    pub fn is_krb5(&self) -> bool {
        self.is_krb5_mech() && self.gss_service == Some(RPC_GSS_SVC_NONE)
    }

    /// True when this entry is Kerberos V5 with integrity (`krb5i`,
    /// `RPC_GSS_SVC_INTEGRITY`).
    #[must_use]
    pub fn is_krb5i(&self) -> bool {
        self.is_krb5_mech() && self.gss_service == Some(RPC_GSS_SVC_INTEGRITY)
    }

    /// True when this entry is Kerberos V5 with privacy (`krb5p`,
    /// `RPC_GSS_SVC_PRIVACY`).
    #[must_use]
    pub fn is_krb5p(&self) -> bool {
        self.is_krb5_mech() && self.gss_service == Some(RPC_GSS_SVC_PRIVACY)
    }

    /// True when this entry is an `RPCSEC_GSS` entry advertising the
    /// NFSv4.1 SSV mechanism (`1.3.6.1.4.1.28882.1.1`, RFC 8881 sec. 2.10.9).
    #[must_use]
    pub fn is_ssv_mech(&self) -> bool {
        self.flavor == RPCSEC_GSS && self.gss_oid.as_deref() == Some(crate::ssv::SSV_MECH_OID.as_slice())
    }
}

// --- NFSv4 status codes ---

/// NFSv4 status codes (RFC 7530 S13.1).
///
/// Every status RFC 7530 defines is a named variant; anything else is
/// captured as `Unknown(u32)` so callers can still inspect the raw code
/// rather than silently mapping every unrecognized value to `BadXdr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Nfs4Status {
    /// No error (`NFS4_OK` = 0).
    Ok,
    /// Not owner (`NFS4ERR_PERM` = 1, RFC 7530 S13.1.6.2).
    Perm,
    /// No such file or directory (`NFS4ERR_NOENT` = 2, RFC 7530 S13.1.4.8).
    NoEnt,
    /// I/O error (`NFS4ERR_IO` = 5, RFC 7530 S13.1.4.6).
    Io,
    /// No such device or address (`NFS4ERR_NXIO` = 6, RFC 7530 S13.1.4.11).
    Nxio,
    /// Permission denied (`NFS4ERR_ACCESS` = 13, RFC 7530 S13.1.6.1).
    Acces,
    /// File exists (`NFS4ERR_EXIST` = 17, RFC 7530 S13.1.4.3).
    Exist,
    /// Not a directory (`NFS4ERR_NOTDIR` = 20, RFC 7530 S13.1.2.6).
    NotDir,
    /// Is a directory (`NFS4ERR_ISDIR` = 21, RFC 7530 S13.1.2.3).
    IsDir,
    /// Invalid argument (`NFS4ERR_INVAL` = 22, RFC 7530 S13.1.1.4).
    Inval,
    /// File too large (`NFS4ERR_FBIG` = 27, RFC 7530 S13.1.4.4).
    Fbig,
    /// No space on device (`NFS4ERR_NOSPC` = 28, RFC 7530 S13.1.4.9).
    NoSpc,
    /// Read-only filesystem (`NFS4ERR_ROFS` = 30, RFC 7530 S13.1.4.13).
    Rofs,
    /// Name too long (`NFS4ERR_NAMETOOLONG` = 63, RFC 7530 S13.1.7.3).
    NameTooLong,
    /// Directory not empty (`NFS4ERR_NOTEMPTY` = 66, RFC 7530 S13.1.4.10).
    NotEmpty,
    /// Stale file handle (`NFS4ERR_STALE` = 70, RFC 7530 S13.1.2.7).
    Stale,
    /// Illegal file handle (`NFS4ERR_BADHANDLE` = 10001, RFC 7530 S13.1.2.1).
    BadHandle,
    /// Bad cookie for READDIR (`NFS4ERR_BAD_COOKIE` = 10003, RFC 7530 S13.1.1.2).
    BadCookie,
    /// Operation not supported by server (`NFS4ERR_NOTSUPP` = 10004, RFC 7530 S13.1.1.5).
    NotSupp,
    /// Lock request denied (`NFS4ERR_DENIED` = 10010, RFC 7530 S13.1.8.4).
    Denied,
    /// Lock lease expired (`NFS4ERR_EXPIRED` = 10011, RFC 7530 S13.1.5.3).
    Expired,
    /// File is locked (`NFS4ERR_LOCKED` = 10012, RFC 7530 S13.1.8.5).
    Locked,
    /// Wrong security flavor for this export (`NFS4ERR_WRONGSEC` = 10016, RFC 7530 S13.1.6.3).
    WrongSec,
    /// Filesystem has been moved (`NFS4ERR_MOVED` = 10019, RFC 7530 S13.1.2.4).
    Moved,
    /// Malformed XDR in request (`NFS4ERR_BADXDR` = 10036, RFC 7530 S13.1.1.1).
    BadXdr,
    /// Cross-device link (`NFS4ERR_XDEV` = 18, RFC 7530 S13.1.4.14).
    Xdev,
    /// Too many hard links (`NFS4ERR_MLINK` = 31, RFC 7530 S13.1.4.7).
    Mlink,
    /// Disk quota exceeded (`NFS4ERR_DQUOT` = 69, RFC 7530 S13.1.4.2).
    Dquot,
    /// Buffer too small for result (`NFS4ERR_TOOSMALL` = 10005, RFC 7530 S13.1.1.7).
    TooSmall,
    /// Internal server error (`NFS4ERR_SERVERFAULT` = 10006, RFC 7530 S13.1.1.6).
    ServerFault,
    /// Object type mismatch (`NFS4ERR_BADTYPE` = 10007, RFC 7530 S13.1.4.1).
    BadType,
    /// Operation delayed, retry later (`NFS4ERR_DELAY` = 10008, RFC 7530 S13.1.1.3).
    Delay,
    /// Attributes are the same (`NFS4ERR_SAME` = 10009, RFC 7530 S13.1.11.4).
    Same,
    /// Server in grace period (`NFS4ERR_GRACE` = 10013, RFC 7530 S13.1.9.1).
    Grace,
    /// File handle has expired (`NFS4ERR_FHEXPIRED` = 10014, RFC 7530 S13.1.2.2).
    FhExpired,
    /// Share reservation conflict (`NFS4ERR_SHARE_DENIED` = 10015, RFC 7530 S13.1.8.10).
    ShareDenied,
    /// Client ID already in use (`NFS4ERR_CLID_INUSE` = 10017, RFC 7530 S13.1.10.1).
    ClidInuse,
    /// Server resource exhaustion (`NFS4ERR_RESOURCE` = 10018, RFC 7530 S13.1.3.4).
    Resource,
    /// No current file handle set (`NFS4ERR_NOFILEHANDLE` = 10020, RFC 7530 S13.1.2.5).
    NoFilehandle,
    /// Minor version not supported (`NFS4ERR_MINOR_VERS_MISMATCH` = 10021, RFC 7530 S13.1.3.2).
    MinorVersMismatch,
    /// Client ID is stale (`NFS4ERR_STALE_CLIENTID` = 10022, RFC 7530 S13.1.10.2).
    StaleClientid,
    /// Stateid is stale (`NFS4ERR_STALE_STATEID` = 10023, RFC 7530 S13.1.5.6).
    StaleStateid,
    /// Stateid has old seqid (`NFS4ERR_OLD_STATEID` = 10024, RFC 7530 S13.1.5.5).
    OldStateid,
    /// Stateid is invalid (`NFS4ERR_BAD_STATEID` = 10025, RFC 7530 S13.1.5.2).
    BadStateid,
    /// Sequence ID is invalid (`NFS4ERR_BAD_SEQID` = 10026, RFC 7530 S13.1.8.2).
    BadSeqid,
    /// VERIFY found attributes differ (`NFS4ERR_NOT_SAME` = 10027, RFC 7530 S13.1.11.3).
    NotSame,
    /// Lock range not supported (`NFS4ERR_LOCK_RANGE` = 10028, RFC 7530 S13.1.8.8).
    LockRange,
    /// Should have followed a symlink (`NFS4ERR_SYMLINK` = 10029, RFC 7530 S13.1.2.8).
    Symlink,
    /// RESTOREFH with no saved handle (`NFS4ERR_RESTOREFH` = 10030, RFC 7530 S13.1.4.12).
    RestoreFh,
    /// Lease has moved to another server (`NFS4ERR_LEASE_MOVED` = 10031, RFC 7530 S13.1.5.4).
    LeaseMoved,
    /// Attribute not supported (`NFS4ERR_ATTRNOTSUPP` = 10032, RFC 7530 S13.1.11.1).
    AttrNotSupp,
    /// Reclaim outside grace period (`NFS4ERR_NO_GRACE` = 10033, RFC 7530 S13.1.9.2).
    NoGrace,
    /// Reclaim of bad state (`NFS4ERR_RECLAIM_BAD` = 10034, RFC 7530 S13.1.9.3).
    ReclaimBad,
    /// Reclaim conflict with another client (`NFS4ERR_RECLAIM_CONFLICT` = 10035, RFC 7530 S13.1.9.4).
    ReclaimConflict,
    /// Locks are still held (`NFS4ERR_LOCKS_HELD` = 10037, RFC 7530 S13.1.8.6).
    LocksHeld,
    /// Conflicting open mode (`NFS4ERR_OPENMODE` = 10038, RFC 7530 S13.1.8.9).
    Openmode,
    /// Owner translation failed (`NFS4ERR_BADOWNER` = 10039, RFC 7530 S13.1.11.2).
    BadOwner,
    /// Invalid character in name (`NFS4ERR_BADCHAR` = 10040, RFC 7530 S13.1.7.1).
    BadChar,
    /// Invalid name (`NFS4ERR_BADNAME` = 10041, RFC 7530 S13.1.7.2).
    BadName,
    /// Lock range not representable (`NFS4ERR_BAD_RANGE` = 10042, RFC 7530 S13.1.8.1).
    BadRange,
    /// Locking not supported (`NFS4ERR_LOCK_NOTSUPP` = 10043, RFC 7530 S13.1.8.7).
    LockNotSupp,
    /// Illegal operation code (`NFS4ERR_OP_ILLEGAL` = 10044, RFC 7530 S13.1.3.3).
    OpIllegal,
    /// Deadlock detected (`NFS4ERR_DEADLOCK` = 10045, RFC 7530 S13.1.8.3).
    Deadlock,
    /// File is open, operation not allowed (`NFS4ERR_FILE_OPEN` = 10046, RFC 7530 S13.1.4.5).
    FileOpen,
    /// State revoked by admin (`NFS4ERR_ADMIN_REVOKED` = 10047, RFC 7530 S13.1.5.1).
    AdminRevoked,
    /// Callback path down (`NFS4ERR_CB_PATH_DOWN` = 10048, RFC 7530 S13.1.12.1).
    CbPathDown,

    // --- NFSv4.1 status codes (RFC 8881 S15.1) ---
    /// Invalid pNFS I/O mode (`NFS4ERR_BADIOMODE` = 10049, RFC 8881 S15.1.10.1).
    BadIoMode,
    /// Invalid pNFS layout (`NFS4ERR_BADLAYOUT` = 10050, RFC 8881 S15.1.10.2).
    BadLayout,
    /// Session MAC digest mismatch (`NFS4ERR_BAD_SESSION_DIGEST` = 10051, RFC 8881 S15.1.12.2).
    BadSessionDigest,
    /// Invalid session ID (`NFS4ERR_BADSESSION` = 10052, RFC 8881 S15.1.11.1).
    BadSession,
    /// Invalid slot ID (`NFS4ERR_BADSLOT` = 10053, RFC 8881 S15.1.11.2).
    BadSlot,
    /// Reclaim already completed (`NFS4ERR_COMPLETE_ALREADY` = 10054, RFC 8881 S15.1.9.1).
    CompleteAlready,
    /// Connection not bound to session (`NFS4ERR_CONN_NOT_BOUND_TO_SESSION` = 10055, RFC 8881 S15.1.11.6).
    ConnNotBoundToSession,
    /// Delegation already wanted (`NFS4ERR_DELEG_ALREADY_WANTED` = 10056, RFC 8881 S15.1.14.1).
    DelegAlreadyWanted,
    /// Backchannel is busy (`NFS4ERR_BACK_CHAN_BUSY` = 10057, RFC 8881 S15.1.12.1).
    BackChanBusy,
    /// Layout unavailable, try later (`NFS4ERR_LAYOUTTRYLATER` = 10058, RFC 8881 S15.1.10.3).
    LayoutTryLater,
    /// No layout available for file (`NFS4ERR_LAYOUTUNAVAILABLE` = 10059, RFC 8881 S15.1.10.4).
    LayoutUnavailable,
    /// No matching layout to return (`NFS4ERR_NOMATCHING_LAYOUT` = 10060, RFC 8881 S15.1.10.5).
    NoMatchingLayout,
    /// Recall conflict prevents grant (`NFS4ERR_RECALLCONFLICT` = 10061, RFC 8881 S15.1.14.3).
    RecallConflict,
    /// Unknown pNFS layout type (`NFS4ERR_UNKNOWN_LAYOUTTYPE` = 10062, RFC 8881 S15.1.10.9).
    UnknownLayoutType,
    /// Sequence operation misordered (`NFS4ERR_SEQ_MISORDERED` = 10063, RFC 8881 S15.1.11.8).
    SeqMisordered,
    /// SEQUENCE not first in COMPOUND (`NFS4ERR_SEQUENCE_POS` = 10064, RFC 8881 S15.1.3.10).
    SequencePos,
    /// Request too large for session (`NFS4ERR_REQ_TOO_BIG` = 10065, RFC 8881 S15.1.3.8).
    ReqTooBig,
    /// Reply too large for slot (`NFS4ERR_REP_TOO_BIG` = 10066, RFC 8881 S15.1.3.6).
    RepTooBig,
    /// Reply too large to cache in slot (`NFS4ERR_REP_TOO_BIG_TO_CACHE` = 10067, RFC 8881 S15.1.3.7).
    RepTooBigToCache,
    /// Retried request whose reply was not cached (`NFS4ERR_RETRY_UNCACHED_REP` = 10068, RFC 8881 S15.1.3.9).
    RetryUncachedRep,
    /// Compound not safe for replay (`NFS4ERR_UNSAFE_COMPOUND` = 10069, RFC 8881 S15.1.3.12).
    UnsafeCompound,
    /// Too many ops in COMPOUND (`NFS4ERR_TOO_MANY_OPS` = 10070, RFC 8881 S15.1.3.11).
    TooManyOps,
    /// Op requires a session but none established (`NFS4ERR_OP_NOT_IN_SESSION` = 10071, RFC 8881 S15.1.3.5).
    OpNotInSession,
    /// Hash algorithm unsupported (`NFS4ERR_HASH_ALG_UNSUPP` = 10072, RFC 8881 S15.1.13.4).
    HashAlgUnsupp,
    // 10073 is unassigned in RFC 8881.
    /// Client ID is busy (`NFS4ERR_CLIENTID_BUSY` = 10074, RFC 8881 S15.1.13.1).
    ClientidBusy,
    /// I/O to pNFS hole (`NFS4ERR_PNFS_IO_HOLE` = 10075, RFC 8881 S15.1.10.6).
    PnfsIoHole,
    /// Retry with different args for same slot/seq (`NFS4ERR_SEQ_FALSE_RETRY` = 10076, RFC 8881 S15.1.11.7).
    SeqFalseRetry,
    /// Invalid highest slot value (`NFS4ERR_BAD_HIGH_SLOT` = 10077, RFC 8881 S15.1.11.3).
    BadHighSlot,
    /// Session is dead (`NFS4ERR_DEADSESSION` = 10078, RFC 8881 S15.1.11.5).
    DeadSession,
    /// Encryption algorithm unsupported (`NFS4ERR_ENCR_ALG_UNSUPP` = 10079, RFC 8881 S15.1.13.3).
    EncrAlgUnsupp,
    /// No layout for pNFS operation (`NFS4ERR_PNFS_NO_LAYOUT` = 10080, RFC 8881 S15.1.10.7).
    PnfsNoLayout,
    /// Op must be the only op in COMPOUND (`NFS4ERR_NOT_ONLY_OP` = 10081, RFC 8881 S15.1.3.3).
    NotOnlyOp,
    /// Wrong credentials for operation (`NFS4ERR_WRONG_CRED` = 10082, RFC 8881 S15.1.6.4).
    WrongCred,
    /// Wrong file type for operation (`NFS4ERR_WRONG_TYPE` = 10083, RFC 8881 S15.1.2.9).
    WrongType,
    /// Directory delegation unavailable (`NFS4ERR_DIRDELEG_UNAVAIL` = 10084, RFC 8881 S15.1.14.2).
    DirDelegUnavail,
    /// Delegation rejected by client (`NFS4ERR_REJECT_DELEG` = 10085, RFC 8881 S15.1.14.4).
    RejectDeleg,
    /// Layout return conflicts (`NFS4ERR_RETURNCONFLICT` = 10086, RFC 8881 S15.1.10.8).
    ReturnConflict,
    /// Delegation has been revoked (`NFS4ERR_DELEG_REVOKED` = 10087, RFC 8881 S15.1.5.3).
    DelegRevoked,

    // --- NFSv4.2 status codes (RFC 7862 S11.1) ---
    /// Inter-server copy partner not supported (`NFS4ERR_PARTNER_NOTSUPP` = 10088, RFC 7862 S11.1.2.4).
    PartnerNotSupp,
    /// Inter-server copy partner not authorized (`NFS4ERR_PARTNER_NO_AUTH` = 10089, RFC 7862 S11.1.2.3).
    PartnerNoAuth,
    /// Union discriminant not supported (`NFS4ERR_UNION_NOTSUPP` = 10090, RFC 7862 S11.1.1.1).
    UnionNotSupp,
    /// Offload operation denied (`NFS4ERR_OFFLOAD_DENIED` = 10091, RFC 7862 S11.1.2.1).
    OffloadDenied,
    /// Wrong label format specifier (`NFS4ERR_WRONG_LFS` = 10092, RFC 7862 S11.1.3.2).
    WrongLfs,
    /// Bad security label (`NFS4ERR_BADLABEL` = 10093, RFC 7862 S11.1.3.1).
    BadLabel,
    /// Offload has no requirements match (`NFS4ERR_OFFLOAD_NO_REQS` = 10094, RFC 7862 S11.1.2.2).
    OffloadNoReqs,
    /// Extended attribute does not exist (`NFS4ERR_NOXATTR` = 10095, RFC 8276 S8.3.1).
    NoXattr,
    /// Extended attribute value is too big (`NFS4ERR_XATTR2BIG` = 10096, RFC 8276 S8.3.2).
    Xattr2Big,

    /// Any status code not explicitly listed above.
    Unknown(u32),
}

impl Nfs4Status {
    /// Decode a u32 from the wire into a known variant or `Unknown`.
    #[must_use]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::Ok,
            1 => Self::Perm,
            2 => Self::NoEnt,
            5 => Self::Io,
            6 => Self::Nxio,
            13 => Self::Acces,
            17 => Self::Exist,
            18 => Self::Xdev,
            20 => Self::NotDir,
            21 => Self::IsDir,
            22 => Self::Inval,
            27 => Self::Fbig,
            28 => Self::NoSpc,
            30 => Self::Rofs,
            31 => Self::Mlink,
            63 => Self::NameTooLong,
            66 => Self::NotEmpty,
            69 => Self::Dquot,
            70 => Self::Stale,
            10001 => Self::BadHandle,
            10003 => Self::BadCookie,
            10004 => Self::NotSupp,
            10005 => Self::TooSmall,
            10006 => Self::ServerFault,
            10007 => Self::BadType,
            10008 => Self::Delay,
            10009 => Self::Same,
            10010 => Self::Denied,
            10011 => Self::Expired,
            10012 => Self::Locked,
            10013 => Self::Grace,
            10014 => Self::FhExpired,
            10015 => Self::ShareDenied,
            10016 => Self::WrongSec,
            10017 => Self::ClidInuse,
            10018 => Self::Resource,
            10019 => Self::Moved,
            10020 => Self::NoFilehandle,
            10021 => Self::MinorVersMismatch,
            10022 => Self::StaleClientid,
            10023 => Self::StaleStateid,
            10024 => Self::OldStateid,
            10025 => Self::BadStateid,
            10026 => Self::BadSeqid,
            10027 => Self::NotSame,
            10028 => Self::LockRange,
            10029 => Self::Symlink,
            10030 => Self::RestoreFh,
            10031 => Self::LeaseMoved,
            10032 => Self::AttrNotSupp,
            10033 => Self::NoGrace,
            10034 => Self::ReclaimBad,
            10035 => Self::ReclaimConflict,
            10036 => Self::BadXdr,
            10037 => Self::LocksHeld,
            10038 => Self::Openmode,
            10039 => Self::BadOwner,
            10040 => Self::BadChar,
            10041 => Self::BadName,
            10042 => Self::BadRange,
            10043 => Self::LockNotSupp,
            10044 => Self::OpIllegal,
            10045 => Self::Deadlock,
            10046 => Self::FileOpen,
            10047 => Self::AdminRevoked,
            10048 => Self::CbPathDown,
            // v4.1 (RFC 8881)
            10049 => Self::BadIoMode,
            10050 => Self::BadLayout,
            10051 => Self::BadSessionDigest,
            10052 => Self::BadSession,
            10053 => Self::BadSlot,
            10054 => Self::CompleteAlready,
            10055 => Self::ConnNotBoundToSession,
            10056 => Self::DelegAlreadyWanted,
            10057 => Self::BackChanBusy,
            10058 => Self::LayoutTryLater,
            10059 => Self::LayoutUnavailable,
            10060 => Self::NoMatchingLayout,
            10061 => Self::RecallConflict,
            10062 => Self::UnknownLayoutType,
            10063 => Self::SeqMisordered,
            10064 => Self::SequencePos,
            10065 => Self::ReqTooBig,
            10066 => Self::RepTooBig,
            10067 => Self::RepTooBigToCache,
            10068 => Self::RetryUncachedRep,
            10069 => Self::UnsafeCompound,
            10070 => Self::TooManyOps,
            10071 => Self::OpNotInSession,
            10072 => Self::HashAlgUnsupp,
            // 10073 unassigned
            10074 => Self::ClientidBusy,
            10075 => Self::PnfsIoHole,
            10076 => Self::SeqFalseRetry,
            10077 => Self::BadHighSlot,
            10078 => Self::DeadSession,
            10079 => Self::EncrAlgUnsupp,
            10080 => Self::PnfsNoLayout,
            10081 => Self::NotOnlyOp,
            10082 => Self::WrongCred,
            10083 => Self::WrongType,
            10084 => Self::DirDelegUnavail,
            10085 => Self::RejectDeleg,
            10086 => Self::ReturnConflict,
            10087 => Self::DelegRevoked,
            // v4.2 (RFC 7862)
            10088 => Self::PartnerNotSupp,
            10089 => Self::PartnerNoAuth,
            10090 => Self::UnionNotSupp,
            10091 => Self::OffloadDenied,
            10092 => Self::WrongLfs,
            10093 => Self::BadLabel,
            10094 => Self::OffloadNoReqs,
            10095 => Self::NoXattr,
            10096 => Self::Xattr2Big,
            other => Self::Unknown(other),
        }
    }

    /// Convert back to the raw u32 wire value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::Ok => 0,
            Self::Perm => 1,
            Self::NoEnt => 2,
            Self::Io => 5,
            Self::Nxio => 6,
            Self::Acces => 13,
            Self::Exist => 17,
            Self::Xdev => 18,
            Self::NotDir => 20,
            Self::IsDir => 21,
            Self::Inval => 22,
            Self::Fbig => 27,
            Self::NoSpc => 28,
            Self::Rofs => 30,
            Self::Mlink => 31,
            Self::NameTooLong => 63,
            Self::NotEmpty => 66,
            Self::Dquot => 69,
            Self::Stale => 70,
            Self::BadHandle => 10001,
            Self::BadCookie => 10003,
            Self::NotSupp => 10004,
            Self::TooSmall => 10005,
            Self::ServerFault => 10006,
            Self::BadType => 10007,
            Self::Delay => 10008,
            Self::Same => 10009,
            Self::Denied => 10010,
            Self::Expired => 10011,
            Self::Locked => 10012,
            Self::Grace => 10013,
            Self::FhExpired => 10014,
            Self::ShareDenied => 10015,
            Self::WrongSec => 10016,
            Self::ClidInuse => 10017,
            Self::Resource => 10018,
            Self::Moved => 10019,
            Self::NoFilehandle => 10020,
            Self::MinorVersMismatch => 10021,
            Self::StaleClientid => 10022,
            Self::StaleStateid => 10023,
            Self::OldStateid => 10024,
            Self::BadStateid => 10025,
            Self::BadSeqid => 10026,
            Self::NotSame => 10027,
            Self::LockRange => 10028,
            Self::Symlink => 10029,
            Self::RestoreFh => 10030,
            Self::LeaseMoved => 10031,
            Self::AttrNotSupp => 10032,
            Self::NoGrace => 10033,
            Self::ReclaimBad => 10034,
            Self::ReclaimConflict => 10035,
            Self::BadXdr => 10036,
            Self::LocksHeld => 10037,
            Self::Openmode => 10038,
            Self::BadOwner => 10039,
            Self::BadChar => 10040,
            Self::BadName => 10041,
            Self::BadRange => 10042,
            Self::LockNotSupp => 10043,
            Self::OpIllegal => 10044,
            Self::Deadlock => 10045,
            Self::FileOpen => 10046,
            Self::AdminRevoked => 10047,
            Self::CbPathDown => 10048,
            // v4.1
            Self::BadIoMode => 10049,
            Self::BadLayout => 10050,
            Self::BadSessionDigest => 10051,
            Self::BadSession => 10052,
            Self::BadSlot => 10053,
            Self::CompleteAlready => 10054,
            Self::ConnNotBoundToSession => 10055,
            Self::DelegAlreadyWanted => 10056,
            Self::BackChanBusy => 10057,
            Self::LayoutTryLater => 10058,
            Self::LayoutUnavailable => 10059,
            Self::NoMatchingLayout => 10060,
            Self::RecallConflict => 10061,
            Self::UnknownLayoutType => 10062,
            Self::SeqMisordered => 10063,
            Self::SequencePos => 10064,
            Self::ReqTooBig => 10065,
            Self::RepTooBig => 10066,
            Self::RepTooBigToCache => 10067,
            Self::RetryUncachedRep => 10068,
            Self::UnsafeCompound => 10069,
            Self::TooManyOps => 10070,
            Self::OpNotInSession => 10071,
            Self::HashAlgUnsupp => 10072,
            Self::ClientidBusy => 10074,
            Self::PnfsIoHole => 10075,
            Self::SeqFalseRetry => 10076,
            Self::BadHighSlot => 10077,
            Self::DeadSession => 10078,
            Self::EncrAlgUnsupp => 10079,
            Self::PnfsNoLayout => 10080,
            Self::NotOnlyOp => 10081,
            Self::WrongCred => 10082,
            Self::WrongType => 10083,
            Self::DirDelegUnavail => 10084,
            Self::RejectDeleg => 10085,
            Self::ReturnConflict => 10086,
            Self::DelegRevoked => 10087,
            // v4.2
            Self::PartnerNotSupp => 10088,
            Self::PartnerNoAuth => 10089,
            Self::UnionNotSupp => 10090,
            Self::OffloadDenied => 10091,
            Self::WrongLfs => 10092,
            Self::BadLabel => 10093,
            Self::OffloadNoReqs => 10094,
            Self::NoXattr => 10095,
            Self::Xattr2Big => 10096,
            Self::Unknown(v) => v,
        }
    }

    /// True when the server returned success (`NFS4_OK` = 0, RFC 7530 S13.1).
    #[must_use]
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Ok)
    }

    /// True for permission errors (`NFS4ERR_PERM`, `NFS4ERR_ACCESS`).
    ///
    /// Expected during credential probing -- must never trip the circuit breaker.
    #[must_use]
    pub const fn is_permission_denied(self) -> bool {
        matches!(self, Self::Perm | Self::Acces)
    }

    /// True when the file handle was well-formed but names nothing that exists.
    ///
    /// `NFS4ERR_STALE` (70, RFC 7530 S13.1.2.7) is the positive half of the
    /// handle oracle: the server parsed the handle layout and looked it up,
    /// so only the inode/generation is wrong.
    #[must_use]
    pub const fn is_stale(self) -> bool {
        matches!(self, Self::Stale)
    }

    /// True for "no such file or directory" (`NFS4ERR_NOENT` = 2, RFC 7530 S13.1.4.8).
    #[must_use]
    pub const fn is_not_found(self) -> bool {
        matches!(self, Self::NoEnt)
    }

    /// True for a status that reports trouble on the server and not a
    /// decision about the request: `NFS4ERR_IO`, `NFS4ERR_DELAY`,
    /// `NFS4ERR_RESOURCE`, `NFS4ERR_SERVERFAULT`.
    ///
    /// A permission denial is never transient: it is the expected answer when
    /// probing identities. A status arrives inside a successful RPC reply, so
    /// none of this is evidence about the connection; a caller that tracks a
    /// host's health should count transport failures, not statuses.
    #[must_use]
    pub const fn is_transient(self) -> bool {
        matches!(self, Self::Io | Self::Delay | Self::Resource | Self::ServerFault)
    }

    /// True for stateid-related errors that indicate stale or revoked state
    /// (RFC 7530 S13.1.5, RFC 8881 S15.1.5).
    ///
    /// Callers should discard the affected stateid and re-open / re-lock.
    #[must_use]
    pub const fn is_stateid_error(self) -> bool {
        matches!(self, Self::StaleStateid | Self::OldStateid | Self::BadStateid | Self::Expired | Self::AdminRevoked | Self::DelegRevoked)
    }

    /// True for lease-level errors affecting the client ID or its leases
    /// (RFC 7530 S13.1.5 & S13.1.10, RFC 7931 S5.2.2 & S6.1.3).
    ///
    /// `StaleClientid` and `Expired` require client ID re-establishment;
    /// `LeaseMoved` requires acknowledging migrated filesystems with
    /// `GETATTR(fs_locations) + RENEW` while the lease remains valid.
    #[must_use]
    pub const fn is_lease_error(self) -> bool {
        matches!(self, Self::StaleClientid | Self::Expired | Self::LeaseMoved)
    }

    /// True for filesystem migration or referral errors (`NFS4ERR_MOVED`,
    /// `NFS4ERR_LEASE_MOVED`; RFC 7530 S8, RFC 7931 S6, RFC 8587 S6).
    #[must_use]
    pub const fn is_migration_error(self) -> bool {
        matches!(self, Self::Moved | Self::LeaseMoved)
    }

    /// True for grace-period errors during server recovery.
    #[must_use]
    pub const fn is_grace_error(self) -> bool {
        matches!(self, Self::Grace | Self::NoGrace | Self::ReclaimBad | Self::ReclaimConflict | Self::CompleteAlready)
    }

    /// True for labeled NFS security-label errors (RFC 7862 S11.1.3).
    #[must_use]
    pub const fn is_label_error(self) -> bool {
        matches!(self, Self::BadLabel | Self::WrongLfs)
    }

    /// True for extended-attribute errors (RFC 8276 S8.3).
    #[must_use]
    pub const fn is_xattr_error(self) -> bool {
        matches!(self, Self::NoXattr | Self::Xattr2Big)
    }

    /// True for locking and share-reservation errors.
    #[must_use]
    pub const fn is_lock_error(self) -> bool {
        matches!(self, Self::Denied | Self::Locked | Self::ShareDenied | Self::BadSeqid | Self::LockRange | Self::LocksHeld | Self::Openmode | Self::BadRange | Self::LockNotSupp | Self::Deadlock)
    }

    // --- Single-variant predicates for crash recovery scenarios ---

    /// True when the server is in grace period and only allows reclaim operations.
    #[must_use]
    pub const fn is_grace(self) -> bool {
        matches!(self, Self::Grace)
    }

    /// True when the client ID is stale (server rebooted or client expired).
    #[must_use]
    pub const fn is_stale_clientid(self) -> bool {
        matches!(self, Self::StaleClientid)
    }

    /// True for the errors after which a state-owner's sequence id does not
    /// advance (RFC 7530 sec. 9.1.7).
    ///
    /// After any other result -- success or failure -- of CLOSE, LOCK, LOCKU,
    /// OPEN, `OPEN_CONFIRM` or `OPEN_DOWNGRADE`, the server expects the next
    /// seqid. After these, it still expects the same one.
    #[must_use]
    pub const fn leaves_seqid_unchanged(self) -> bool {
        matches!(self, Self::StaleClientid | Self::StaleStateid | Self::BadStateid | Self::BadSeqid | Self::BadXdr | Self::Resource | Self::NoFilehandle | Self::Moved)
    }

    /// True when all state for this client has expired.
    #[must_use]
    pub const fn is_expired(self) -> bool {
        matches!(self, Self::Expired)
    }

    // --- NFSv4.1 session predicates ---

    /// True for session-level errors that require session re-establishment.
    #[must_use]
    pub const fn is_session_error(self) -> bool {
        matches!(self, Self::BadSession | Self::DeadSession | Self::ConnNotBoundToSession)
    }

    /// True for slot/sequence errors in the v4.1 session model.
    #[must_use]
    pub const fn is_sequence_error(self) -> bool {
        matches!(self, Self::BadSlot | Self::BadHighSlot | Self::SeqMisordered | Self::SeqFalseRetry | Self::SequencePos | Self::RetryUncachedRep)
    }

    /// True for pNFS layout errors (RFC 8881 S15.1.10).
    #[must_use]
    pub const fn is_layout_error(self) -> bool {
        matches!(self, Self::BadIoMode | Self::BadLayout | Self::LayoutTryLater | Self::LayoutUnavailable | Self::NoMatchingLayout | Self::UnknownLayoutType | Self::PnfsIoHole | Self::PnfsNoLayout | Self::ReturnConflict)
    }

    /// True for copy/offload errors (RFC 7862 S11.1.2).
    #[must_use]
    pub const fn is_offload_error(self) -> bool {
        matches!(self, Self::PartnerNotSupp | Self::PartnerNoAuth | Self::OffloadDenied | Self::OffloadNoReqs)
    }
}

impl core::fmt::Display for Nfs4Status {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Ok => f.write_str("NFS4_OK"),
            Self::Perm => f.write_str("NFS4ERR_PERM"),
            Self::NoEnt => f.write_str("NFS4ERR_NOENT"),
            Self::Io => f.write_str("NFS4ERR_IO"),
            Self::Nxio => f.write_str("NFS4ERR_NXIO"),
            Self::Acces => f.write_str("NFS4ERR_ACCESS"),
            Self::Exist => f.write_str("NFS4ERR_EXIST"),
            Self::Xdev => f.write_str("NFS4ERR_XDEV"),
            Self::NotDir => f.write_str("NFS4ERR_NOTDIR"),
            Self::IsDir => f.write_str("NFS4ERR_ISDIR"),
            Self::Inval => f.write_str("NFS4ERR_INVAL"),
            Self::Fbig => f.write_str("NFS4ERR_FBIG"),
            Self::NoSpc => f.write_str("NFS4ERR_NOSPC"),
            Self::Rofs => f.write_str("NFS4ERR_ROFS"),
            Self::Mlink => f.write_str("NFS4ERR_MLINK"),
            Self::NameTooLong => f.write_str("NFS4ERR_NAMETOOLONG"),
            Self::NotEmpty => f.write_str("NFS4ERR_NOTEMPTY"),
            Self::Dquot => f.write_str("NFS4ERR_DQUOT"),
            Self::Stale => f.write_str("NFS4ERR_STALE"),
            Self::BadHandle => f.write_str("NFS4ERR_BADHANDLE"),
            Self::BadCookie => f.write_str("NFS4ERR_BAD_COOKIE"),
            Self::NotSupp => f.write_str("NFS4ERR_NOTSUPP"),
            Self::TooSmall => f.write_str("NFS4ERR_TOOSMALL"),
            Self::ServerFault => f.write_str("NFS4ERR_SERVERFAULT"),
            Self::BadType => f.write_str("NFS4ERR_BADTYPE"),
            Self::Delay => f.write_str("NFS4ERR_DELAY"),
            Self::Same => f.write_str("NFS4ERR_SAME"),
            Self::Denied => f.write_str("NFS4ERR_DENIED"),
            Self::Expired => f.write_str("NFS4ERR_EXPIRED"),
            Self::Locked => f.write_str("NFS4ERR_LOCKED"),
            Self::Grace => f.write_str("NFS4ERR_GRACE"),
            Self::FhExpired => f.write_str("NFS4ERR_FHEXPIRED"),
            Self::ShareDenied => f.write_str("NFS4ERR_SHARE_DENIED"),
            Self::WrongSec => f.write_str("NFS4ERR_WRONGSEC"),
            Self::ClidInuse => f.write_str("NFS4ERR_CLID_INUSE"),
            Self::Resource => f.write_str("NFS4ERR_RESOURCE"),
            Self::Moved => f.write_str("NFS4ERR_MOVED"),
            Self::NoFilehandle => f.write_str("NFS4ERR_NOFILEHANDLE"),
            Self::MinorVersMismatch => f.write_str("NFS4ERR_MINOR_VERS_MISMATCH"),
            Self::StaleClientid => f.write_str("NFS4ERR_STALE_CLIENTID"),
            Self::StaleStateid => f.write_str("NFS4ERR_STALE_STATEID"),
            Self::OldStateid => f.write_str("NFS4ERR_OLD_STATEID"),
            Self::BadStateid => f.write_str("NFS4ERR_BAD_STATEID"),
            Self::BadSeqid => f.write_str("NFS4ERR_BAD_SEQID"),
            Self::NotSame => f.write_str("NFS4ERR_NOT_SAME"),
            Self::LockRange => f.write_str("NFS4ERR_LOCK_RANGE"),
            Self::Symlink => f.write_str("NFS4ERR_SYMLINK"),
            Self::RestoreFh => f.write_str("NFS4ERR_RESTOREFH"),
            Self::LeaseMoved => f.write_str("NFS4ERR_LEASE_MOVED"),
            Self::AttrNotSupp => f.write_str("NFS4ERR_ATTRNOTSUPP"),
            Self::NoGrace => f.write_str("NFS4ERR_NO_GRACE"),
            Self::ReclaimBad => f.write_str("NFS4ERR_RECLAIM_BAD"),
            Self::ReclaimConflict => f.write_str("NFS4ERR_RECLAIM_CONFLICT"),
            Self::BadXdr => f.write_str("NFS4ERR_BADXDR"),
            Self::LocksHeld => f.write_str("NFS4ERR_LOCKS_HELD"),
            Self::Openmode => f.write_str("NFS4ERR_OPENMODE"),
            Self::BadOwner => f.write_str("NFS4ERR_BADOWNER"),
            Self::BadChar => f.write_str("NFS4ERR_BADCHAR"),
            Self::BadName => f.write_str("NFS4ERR_BADNAME"),
            Self::BadRange => f.write_str("NFS4ERR_BAD_RANGE"),
            Self::LockNotSupp => f.write_str("NFS4ERR_LOCK_NOTSUPP"),
            Self::OpIllegal => f.write_str("NFS4ERR_OP_ILLEGAL"),
            Self::Deadlock => f.write_str("NFS4ERR_DEADLOCK"),
            Self::FileOpen => f.write_str("NFS4ERR_FILE_OPEN"),
            Self::AdminRevoked => f.write_str("NFS4ERR_ADMIN_REVOKED"),
            Self::CbPathDown => f.write_str("NFS4ERR_CB_PATH_DOWN"),
            // v4.1
            Self::BadIoMode => f.write_str("NFS4ERR_BADIOMODE"),
            Self::BadLayout => f.write_str("NFS4ERR_BADLAYOUT"),
            Self::BadSessionDigest => f.write_str("NFS4ERR_BAD_SESSION_DIGEST"),
            Self::BadSession => f.write_str("NFS4ERR_BADSESSION"),
            Self::BadSlot => f.write_str("NFS4ERR_BADSLOT"),
            Self::CompleteAlready => f.write_str("NFS4ERR_COMPLETE_ALREADY"),
            Self::ConnNotBoundToSession => f.write_str("NFS4ERR_CONN_NOT_BOUND_TO_SESSION"),
            Self::DelegAlreadyWanted => f.write_str("NFS4ERR_DELEG_ALREADY_WANTED"),
            Self::BackChanBusy => f.write_str("NFS4ERR_BACK_CHAN_BUSY"),
            Self::LayoutTryLater => f.write_str("NFS4ERR_LAYOUTTRYLATER"),
            Self::LayoutUnavailable => f.write_str("NFS4ERR_LAYOUTUNAVAILABLE"),
            Self::NoMatchingLayout => f.write_str("NFS4ERR_NOMATCHING_LAYOUT"),
            Self::RecallConflict => f.write_str("NFS4ERR_RECALLCONFLICT"),
            Self::UnknownLayoutType => f.write_str("NFS4ERR_UNKNOWN_LAYOUTTYPE"),
            Self::SeqMisordered => f.write_str("NFS4ERR_SEQ_MISORDERED"),
            Self::SequencePos => f.write_str("NFS4ERR_SEQUENCE_POS"),
            Self::ReqTooBig => f.write_str("NFS4ERR_REQ_TOO_BIG"),
            Self::RepTooBig => f.write_str("NFS4ERR_REP_TOO_BIG"),
            Self::RepTooBigToCache => f.write_str("NFS4ERR_REP_TOO_BIG_TO_CACHE"),
            Self::RetryUncachedRep => f.write_str("NFS4ERR_RETRY_UNCACHED_REP"),
            Self::UnsafeCompound => f.write_str("NFS4ERR_UNSAFE_COMPOUND"),
            Self::TooManyOps => f.write_str("NFS4ERR_TOO_MANY_OPS"),
            Self::OpNotInSession => f.write_str("NFS4ERR_OP_NOT_IN_SESSION"),
            Self::HashAlgUnsupp => f.write_str("NFS4ERR_HASH_ALG_UNSUPP"),
            Self::ClientidBusy => f.write_str("NFS4ERR_CLIENTID_BUSY"),
            Self::PnfsIoHole => f.write_str("NFS4ERR_PNFS_IO_HOLE"),
            Self::SeqFalseRetry => f.write_str("NFS4ERR_SEQ_FALSE_RETRY"),
            Self::BadHighSlot => f.write_str("NFS4ERR_BAD_HIGH_SLOT"),
            Self::DeadSession => f.write_str("NFS4ERR_DEADSESSION"),
            Self::EncrAlgUnsupp => f.write_str("NFS4ERR_ENCR_ALG_UNSUPP"),
            Self::PnfsNoLayout => f.write_str("NFS4ERR_PNFS_NO_LAYOUT"),
            Self::NotOnlyOp => f.write_str("NFS4ERR_NOT_ONLY_OP"),
            Self::WrongCred => f.write_str("NFS4ERR_WRONG_CRED"),
            Self::WrongType => f.write_str("NFS4ERR_WRONG_TYPE"),
            Self::DirDelegUnavail => f.write_str("NFS4ERR_DIRDELEG_UNAVAIL"),
            Self::RejectDeleg => f.write_str("NFS4ERR_REJECT_DELEG"),
            Self::ReturnConflict => f.write_str("NFS4ERR_RETURNCONFLICT"),
            Self::DelegRevoked => f.write_str("NFS4ERR_DELEG_REVOKED"),
            // v4.2
            Self::PartnerNotSupp => f.write_str("NFS4ERR_PARTNER_NOTSUPP"),
            Self::PartnerNoAuth => f.write_str("NFS4ERR_PARTNER_NO_AUTH"),
            Self::UnionNotSupp => f.write_str("NFS4ERR_UNION_NOTSUPP"),
            Self::OffloadDenied => f.write_str("NFS4ERR_OFFLOAD_DENIED"),
            Self::WrongLfs => f.write_str("NFS4ERR_WRONG_LFS"),
            Self::BadLabel => f.write_str("NFS4ERR_BADLABEL"),
            Self::OffloadNoReqs => f.write_str("NFS4ERR_OFFLOAD_NO_REQS"),
            Self::NoXattr => f.write_str("NFS4ERR_NOXATTR"),
            Self::Xattr2Big => f.write_str("NFS4ERR_XATTR2BIG"),
            Self::Unknown(n) => write!(f, "NFS4ERR_UNKNOWN({n})"),
        }
    }
}

impl std::error::Error for Nfs4Status {}

impl Pack for Nfs4Status {
    fn packed_size(&self) -> usize {
        4
    }

    fn pack(&self, out: &mut impl Write) -> onc_xdr::Result<usize> {
        self.as_u32().pack(out)
    }
}

impl Unpack for Nfs4Status {
    fn unpack(input: &mut impl Read) -> onc_xdr::Result<(Self, usize)> {
        let (v, n) = u32::unpack(input)?;
        Ok((Self::from_u32(v), n))
    }
}

// ---------------------------------------------------------------------------
// Domain types -- stable public API consumed by the shell and analyzer
// ---------------------------------------------------------------------------

/// File type for shell display (RFC 7530 S5.8.1.2).
///
/// Maps from the wire `NfsFtype4` enum but is independent of the wire
/// representation so consumers don't couple to encoding details.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nfs4FileType {
    /// Regular file.
    Regular,
    /// Directory.
    Directory,
    /// Symbolic link.
    Symlink,
    /// Block device.
    BlockDev,
    /// Character device.
    CharDev,
    /// Socket.
    Socket,
    /// Named pipe / FIFO.
    Fifo,
    /// Named attribute.
    NamedAttr,
    /// Named-attribute directory.
    AttrDir,
    /// Unrecognized wire value.
    Unknown,
}

impl From<NfsFtype4> for Nfs4FileType {
    fn from(ft: NfsFtype4) -> Self {
        match ft {
            NfsFtype4::Reg => Self::Regular,
            NfsFtype4::Dir => Self::Directory,
            NfsFtype4::Lnk => Self::Symlink,
            NfsFtype4::Blk => Self::BlockDev,
            NfsFtype4::Chr => Self::CharDev,
            NfsFtype4::Sock => Self::Socket,
            NfsFtype4::Fifo => Self::Fifo,
            NfsFtype4::NamedAttr => Self::NamedAttr,
            NfsFtype4::AttrDir => Self::AttrDir,
            NfsFtype4::Unknown(_) => Self::Unknown,
        }
    }
}

/// Decoded file attributes for shell display.
///
/// Constructed from `Fattr4Decoded` but drops the fields the shell never
/// needs (`lease_time`, acl, filehandle, `fs_locations`, maxread/maxwrite, the
/// space counters, `sec_label`). This is the surface nfswolf's NFSv4 shell
/// backend maps into its version-neutral file info.
#[derive(Debug, Clone, Default)]
pub struct Nfs4FileInfo {
    /// File type (regular, directory, symlink, etc.).
    pub ftype: Option<Nfs4FileType>,
    /// File size in bytes.
    pub size: Option<u64>,
    /// POSIX permission mode bits.
    pub mode: Option<u32>,
    /// Owner name (UTF-8 user@domain or numeric string).
    pub owner: Option<String>,
    /// Owner group name (UTF-8 group@domain or numeric string).
    pub owner_group: Option<String>,
    /// Hard link count.
    pub numlinks: Option<u32>,
    /// Device numbers as (major, minor); (0, 0) for anything but a device node.
    pub rawdev: Option<(u32, u32)>,
    /// File ID / inode number.
    pub fileid: Option<u64>,
    /// Filesystem ID as (major, minor).
    pub fsid: Option<(u64, u64)>,
    /// Change attribute (opaque server-managed version counter).
    pub change: Option<u64>,
    /// Last access time as (seconds, nanoseconds).
    pub time_access: Option<(i64, u32)>,
    /// Last modification time as (seconds, nanoseconds).
    pub time_modify: Option<(i64, u32)>,
    /// Metadata change time as (seconds, nanoseconds).
    pub time_metadata: Option<(i64, u32)>,
}

impl From<Fattr4Decoded> for Nfs4FileInfo {
    fn from(d: Fattr4Decoded) -> Self {
        Self {
            ftype: d.ftype.map(Nfs4FileType::from),
            size: d.size,
            mode: d.mode,
            owner: d.owner,
            owner_group: d.owner_group,
            numlinks: d.numlinks,
            rawdev: d.rawdev,
            fileid: d.fileid,
            fsid: d.fsid,
            change: d.change,
            time_access: d.time_access,
            time_modify: d.time_modify,
            time_metadata: d.time_metadata,
        }
    }
}

/// Directory entry with optional attributes and file handle.
///
/// Built from the raw `DirEntry4` of a READDIR that asked for attributes
/// inline, carrying only what the shell and analyzer need for display and
/// traversal.
#[derive(Debug, Clone)]
pub struct Nfs4DirEntry {
    /// Entry name (component, not a full path), for display.
    ///
    /// A name that is not UTF-8 has its invalid bytes replaced here, so it
    /// may not name the entry any more; [`raw_name`](Self::raw_name) always
    /// does.
    pub name: String,
    /// The name exactly as the server sent it.
    ///
    /// `component4` is a string of bytes under its typedefs (RFC 7530
    /// sec. 2.1), and a server that keeps names as uninterpreted bytes
    /// matches them octet by octet (sec. 12.8). Pass these bytes, not
    /// [`name`](Self::name), to a later LOOKUP, OPEN, REMOVE or RENAME of an
    /// entry whose name is not UTF-8.
    pub raw_name: Vec<u8>,
    /// READDIR cookie for resumption.
    pub cookie: u64,
    /// File handle, present when the READDIR requested the `filehandle`
    /// attribute (attr 19) and the server returned it.
    pub fh: Option<Vec<u8>>,
    /// Decoded attributes, present when the server returned inline
    /// attributes for the entry.
    pub info: Option<Nfs4FileInfo>,
    /// Per-entry attribute error (`FATTR4_RDATTR_ERROR`, attr 11; RFC 7530
    /// sec. 16.24.4), present when `rdattr_error` was requested and the
    /// server reported an error (such as `NFS4ERR_MOVED` for a referral) on
    /// this entry instead of failing the whole READDIR.
    pub rdattr_error: Option<Nfs4Status>,
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
