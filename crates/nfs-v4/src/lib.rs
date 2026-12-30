//! NFS version 4 -- [RFC 7530] (v4.0), [RFC 8881] (v4.1), [RFC 7862] (v4.2).
//!
//! NFSv4 is a different shape from v2 and v3. Rather than one RPC per
//! operation, the client batches operations into a single `COMPOUND` call that
//! the server executes in order against a "current file handle" the operations
//! mutate as they go, so `PUTROOTFH; LOOKUP "etc"; GETFH` is one round trip.
//! MOUNT is gone: the server exports a single pseudo-filesystem tree reached
//! from `PUTROOTFH`.
//!
//! # Scope
//!
//! All three minor versions, in both directions:
//!
//! - **v4.0** (RFC 7530): operations 3-39, stateful OPEN/CLOSE/LOCK under
//!   sequenced state-owners, the SETCLIENTID lifecycle, crash recovery.
//! - **v4.1** (RFC 8881): operations 40-58. Sessions with exactly-once
//!   semantics ([`session41`]), `EXCHANGE_ID` with every state-protection
//!   mode and the SSV's digests and tokens ([`ssv`]), delegations
//!   without an open, directory delegations, and parallel NFS: layouts and
//!   devices of all five layout types ([`pnfs`]).
//! - **v4.2** (RFC 7862): operations 59-71. Sparse files (`READ_PLUS`,
//!   `SEEK`), space reservation, server-side copy and clone, I/O advice,
//!   layout error and statistics reporting, security labels.
//! - **Later extensions**: extended attributes (RFC 8276, operations
//!   72-75), the umask attribute (RFC 8275), delegated timestamps and
//!   open-XOR-delegation (RFC 9754), `LAYOUT_WCC` (RFC 9766, operation 77),
//!   and NVMe namespaces in SCSI layouts (RFC 9561).
//! - **Callbacks** ([`cb`]): every `CB_COMPOUND` operation of all three
//!   minor versions, with a dispatcher that enforces the backchannel's
//!   sequencing rules.
//!
//! Attributes 0 through 86 are typed ([`attr`]).
//!
//! # Layers
//!
//! [`wire`], [`wire_v41`], [`wire_v42`], [`ops`], [`res`], [`attr`] and
//! [`pnfs`] are the wire format and nothing else. [`Nfs4Client`] is a client
//! over them, generic over [`onc_rpc_client::RpcTransport`]; it holds the
//! state the protocol makes a client hold and no policy: no retries, no
//! waiting, no reconnecting.
//!
//! [RFC 7530]: https://www.rfc-editor.org/rfc/rfc7530
//! [RFC 8881]: https://www.rfc-editor.org/rfc/rfc8881
//! [RFC 7862]: https://www.rfc-editor.org/rfc/rfc7862

pub mod attr;
pub mod cb;
pub mod client;
pub mod ops;
pub mod pnfs;
pub mod res;
pub mod session;
pub mod session41;
pub mod ssv;
pub mod state;
pub mod wire;
pub mod wire_v41;
pub mod wire_v42;
mod xdr;

pub use client::{
    CopyNotifyReply, CopyOutcome, CopyRequest, DEFAULT_DIR_PAGE, DirDelegationRequest, DirListing, ExchangeIdReply, Extent, LayoutCommitRequest, LayoutGetReply, LayoutGetRequest, LayoutStatsRequest, MinorVersion, Nfs4Client, Nfs4Error, OpenRequest, READ_FILE_MAX_BYTES, SessionParams,
    SessionRecovery,
};
pub use session::Nfs4Session;
pub use session41::{Nfs41Session, SlotOutcome, SlotReservation};
pub use state::{LockRange, LockState, OpenState};
pub use wire::{
    ACCESS4_DELETE, ACCESS4_EXECUTE, ACCESS4_EXTEND, ACCESS4_LOOKUP, ACCESS4_MODIFY, ACCESS4_READ, ACCESS4_XALIST, ACCESS4_XAREAD, ACCESS4_XAWRITE, ArgOp, AttrRequest, CompoundArgs, CompoundBuilder, CompoundRes, DirEntry4, Fattr4Decoded, NFS4_PROC_COMPOUND, NFS4_PROC_NULL, NFS4_PROGRAM as PROGRAM,
    NFS4_VERSION as VERSION, NFS40_MINORVERSION, NFS41_MINORVERSION, NFS42_MINORVERSION, Nfs4DirEntry, Nfs4FileInfo, Nfs4FileType, Nfs4Status, ResOp, ResOpData, SecInfoEntry,
};
pub use wire::{FATTR4_SEC_LABEL, SecLabel4};
// v4.0 enums and constants.
pub use wire::{CreateMode4, LockType4, NFS4_FHSIZE, NFS4_OPAQUE_LIMIT, NFS4_OTHER_SIZE, NFS4_VERIFIER_SIZE, OpenClaimType4, OpenDelegationType4, OpenType4, StableHow4};
// v4.0 compound types.
pub use wire::{ChangeInfo4, LockDenied4, LockOwner4, Netaddr4, NfsAce4, NfsFtype4, NfsTime4, OpenOwner4, Stateid4, Verifier4};
// v4.0 discriminated unions and fattr4 container.
pub use wire::{CreateHow4, CreateType4, Fattr4, Locker4, OpenClaim4, OpenFlag4};
// v4.0 response-only types.
pub use wire::{OpenDelegation4, SpaceLimit4};
// v4.1 types.
pub use wire_v41::{ChannelAttrs4, DeviceAddr4, DeviceId4, Layout4, LayoutHint4, LayoutIoMode4, LayoutReturn4, LayoutReturnFile4, LayoutType4, LayoutUpdate4, NFS4_SESSIONID_SIZE, NfsImplId4, SecinfoStyle4, SeqStatusFlags, SessionId4};
// v4.2 types.
pub use wire_v42::{AppDataBlock4, CopyConfirmAuthPriv, CopyFromAuthPriv, CopyRequirements4, CopyToAuthPriv, DataContent4, DeviceError4, IoInfo4, Netloc4, ReadPlusContent, SetxattrOption4, WriteResponse4};

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
