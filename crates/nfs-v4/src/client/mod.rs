//! The NFSv4 client: one type for NFSv4.0, 4.1 and 4.2, generic over
//! [`RpcTransport`].
//!
//! A new [`Nfs4Client`] speaks NFSv4.0: each helper sends one COMPOUND with
//! `minorversion` 0. Call [`open_session`](Nfs4Client::open_session) and it
//! speaks NFSv4.1 or 4.2 instead: the same helpers now send their COMPOUNDs
//! inside the session, each behind a SEQUENCE operation on a slot of its
//! own, and the operations those versions added become available.
//!
//! The transport decides everything about connections -- one socket or a
//! pool, pacing, timeouts -- and this module decides nothing about them. It
//! does not retry, wait or reconnect. What it does do on its own is what the
//! protocol requires of any client: keep each session slot's sequence ID in
//! step with the server ([`session41`](crate::session41)), and keep each
//! NFSv4.0 state-owner's.
//!
//! The helpers are grouped by what they need:
//!
//! - in this module, the session itself and everything that works on a bare
//!   filehandle in any version: lookup, attributes, directories, unlocked
//!   reads;
//! - in `state`, opens, byte-range locks and delegations;
//! - in `v41`, what NFSv4.1 added: stateid management, pNFS layouts and
//!   devices, directory delegations;
//! - in `v42`, what NFSv4.2 added: sparse files, server-side copy, clone,
//!   extended attributes.

mod state;
mod v41;
mod v42;

use std::collections::HashSet;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use onc_rpc_client::RpcTransport;

use crate::attr::Fattr4Decoded;
use crate::ops::{ArgOp, CompoundArgs};
use crate::res::{CompoundRes, DirEntry4, ResOpData};
use crate::session::Nfs4Session;
use crate::session41::{Nfs41Session, SlotOutcome, SlotReservation};
use crate::wire::{AttrRequest, ChangeInfo4, CreateType4, Fattr4, LockDenied4, NFS4_PROC_COMPOUND, NFS4_PROC_NULL, NFS4_PROGRAM, NFS4_VERSION, Netaddr4, Nfs4DirEntry, Nfs4FileInfo, Nfs4Status, SecInfoEntry, StableHow4, Stateid4, Verifier4};
use crate::wire_v41::{
    CREATE_SESSION4_FLAG_CONN_BACK_CHAN, CallbackSecParms4, ChannelAttrs4, ChannelDirFromClient4, ChannelDirFromServer4, EXCHGID4_FLAG_CONFIRMED_R, EXCHGID4_FLAG_MASK_PNFS, EXCHGID4_FLAG_UPD_CONFIRMED_REC_A, EXCHGID4_FLAG_USE_NON_PNFS, EXCHGID4_FLAG_USE_PNFS_DS, EXCHGID4_FLAG_USE_PNFS_MDS,
    NfsImplId4, ServerOwner4, SessionId4, StateProtect4A, StateProtect4R,
};

pub use state::OpenRequest;
pub use v41::{DirDelegationRequest, LayoutCommitRequest, LayoutGetReply, LayoutGetRequest};
pub use v42::{CopyNotifyReply, CopyOutcome, CopyRequest, Extent, LayoutStatsRequest};

/// Largest file [`Nfs4Client::read_file`] will assemble in memory.
pub const READ_FILE_MAX_BYTES: usize = 256 * 1024 * 1024;

/// Bytes per READ or WRITE in the whole-file helpers.
pub(crate) const IO_CHUNK: u32 = 65_536;

/// Reply size asked for per READDIR page (`maxcount`) unless the caller
/// names one.
pub const DEFAULT_DIR_PAGE: u32 = 65_536;

/// Smallest READDIR page asked for, whatever the caller or the session says:
/// a `maxcount` too small for one entry gets `NFS4ERR_TOOSMALL`.
const MIN_DIR_PAGE: u32 = 4096;

/// The part of a READDIR page asked for as names: `dircount` is `maxcount`
/// divided by this, as the Linux client sends it.
const DIRCOUNT_SHARE: u32 = 8;

/// A directory with what a listing shows around it: see
/// [`Nfs4Client::list_dir_around`].
#[derive(Debug, Clone, Default)]
pub struct DirListing {
    /// The directory's own attributes; `None` when the server sent none.
    pub this: Option<Nfs4FileInfo>,
    /// The parent directory's handle and attributes; `None` at the top of
    /// the server's namespace, or when the server would not name it.
    pub parent: Option<(Vec<u8>, Option<Nfs4FileInfo>)>,
    /// Every entry of the directory.
    pub entries: Vec<Nfs4DirEntry>,
}

/// A READDIR entry as a listing uses it: the handle taken out of the
/// attributes, the rest of them as file information.
fn plus_entry(e: DirEntry4) -> Nfs4DirEntry {
    let mut attrs = e.attrs;
    let rdattr_error = attrs.as_ref().and_then(Fattr4Decoded::rdattr_error);
    let fh = attrs.as_mut().and_then(|a| a.filehandle.take());
    Nfs4DirEntry { name: display_name(&e.name), raw_name: e.name, cookie: e.cookie, fh, info: attrs.map(Nfs4FileInfo::from), rdattr_error }
}

/// Most READDIR entries a listing will collect before giving up on `eof`.
const MAX_READDIR_ENTRIES: usize = 1_000_000;

// ---------------------------------------------------------------------------
// Minor versions
// ---------------------------------------------------------------------------

/// An NFSv4 minor version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MinorVersion {
    /// NFSv4.0 (RFC 7530).
    V40,
    /// NFSv4.1 (RFC 8881).
    V41,
    /// NFSv4.2 (RFC 7862).
    V42,
}

impl MinorVersion {
    /// The `minorversion` field of a COMPOUND.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::V40 => 0,
            Self::V41 => 1,
            Self::V42 => 2,
        }
    }

    /// The version for a `minorversion` field, if this crate speaks it.
    #[must_use]
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::V40),
            1 => Some(Self::V41),
            2 => Some(Self::V42),
            _ => None,
        }
    }
}

impl std::fmt::Display for MinorVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NFSv4.{}", self.as_u32())
    }
}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// An NFSv4 operation failed.
///
/// Mirrors `Nfs2Error<E>` / `Nfs3Error`: the `Rpc` variant carries the
/// transport-level failure while the others are failures a successful RPC
/// revealed, or ones this client found before sending anything.
#[derive(Debug)]
#[non_exhaustive]
pub enum Nfs4Error<E> {
    /// The RPC call did not reach a protocol answer.
    Rpc(E),
    /// The COMPOUND returned a non-zero status.
    ///
    /// Expected during credential probing -- must not trip the circuit
    /// breaker.
    Status(Nfs4Status),
    /// A required result op was missing or had an unexpected type.
    ///
    /// The server answered `NFS4_OK` but the expected result data (file
    /// handle, directory entries, read data) was absent from the response.
    /// This is a server bug or a wire-level mismatch, not a permissions
    /// issue.
    MissingResult,
    /// The data exceeds a size limit this client imposes.
    ///
    /// Raised by the client, not the server: the server was still answering.
    TooLarge {
        /// The limit, in bytes.
        limit: usize,
    },
    /// A WRITE succeeded but accepted no bytes, so the transfer cannot make
    /// progress.
    WriteStalled {
        /// File offset of the write that accepted nothing.
        offset: u64,
    },
    /// The operation does not exist in the minor version the client is
    /// speaking. Nothing was sent.
    WrongMinorVersion {
        /// The first version that defines the operation, or for an
        /// operation NFSv4.1 removed, NFSv4.0.
        needs: MinorVersion,
        /// The version the client is speaking.
        speaking: MinorVersion,
    },
    /// A value nested in an opaque -- a layout, a device address -- could
    /// not be encoded or decoded.
    Xdr(onc_xdr::Error),
    /// A byte-range lock was refused (`NFS4ERR_DENIED`) because of the lock
    /// this describes.
    Denied(Box<LockDenied4>),
    /// `SETATTR` failed after setting a subset of the requested attributes
    /// (RFC 7530 sec. 16.32.2). `attrsset` is the bitmap of attributes that
    /// were applied before the failure.
    SetattrPartial {
        /// The NFSv4 error status returned by `SETATTR`.
        status: Nfs4Status,
        /// Bitmap of attributes applied before the error.
        attrsset: Vec<u32>,
    },
    /// `SETCLIENTID` returned `NFS4ERR_CLID_INUSE` along with the address of
    /// the client currently holding the ID (RFC 7530 sec. 16.33.2).
    ClientIdInUse(Box<Netaddr4>),
    /// `LAYOUTGET` returned `NFS4ERR_LAYOUTTRYLATER` along with whether the
    /// server will send `CB_RECALLABLE_OBJ_AVAIL` when the layout becomes
    /// available (RFC 8881 sec. 18.43.2).
    LayoutTryLater {
        /// `logr_will_signal_layout_avail`.
        will_signal_layout_avail: bool,
    },
    /// `SET_SSV` succeeded, but the digest in the reply is not the one a
    /// server holding the new SSV would have sent. Whoever answered does
    /// not share the secret.
    SsvDigestMismatch,
}

impl<E: std::fmt::Display> std::fmt::Display for Nfs4Error<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rpc(e) => e.fmt(f),
            Self::Status(s) => write!(f, "NFSv4 error: {s}"),
            Self::MissingResult => f.write_str("NFSv4: expected result op missing from COMPOUND response"),
            Self::TooLarge { limit } => write!(f, "NFSv4: data exceeds the client's {limit}-byte limit"),
            Self::WriteStalled { offset } => write!(f, "NFSv4: WRITE at offset {offset} accepted no bytes"),
            Self::WrongMinorVersion { needs, speaking } => write!(f, "NFSv4: the operation belongs to {needs} and the client is speaking {speaking}"),
            Self::Xdr(e) => write!(f, "NFSv4: {e}"),
            Self::Denied(held) => write!(f, "NFSv4 error: {}: a conflicting lock covers {} bytes from offset {}", Nfs4Status::Denied, held.length, held.offset),
            Self::SetattrPartial { status, .. } => write!(f, "NFSv4 SETATTR error: {status}"),
            Self::ClientIdInUse(addr) => write!(f, "NFSv4 error: {}: in use by {}/{}", Nfs4Status::ClidInuse, addr.netid, addr.addr),
            Self::LayoutTryLater { will_signal_layout_avail } => write!(f, "NFSv4 error: {} (will_signal_layout_avail={will_signal_layout_avail})", Nfs4Status::LayoutTryLater),
            Self::SsvDigestMismatch => f.write_str("NFSv4: the SET_SSV reply's digest does not match the new SSV"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for Nfs4Error<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Rpc(e) => Some(e),
            Self::Status(s) | Self::SetattrPartial { status: s, .. } => Some(s),
            Self::Xdr(e) => Some(e),
            Self::MissingResult | Self::TooLarge { .. } | Self::WriteStalled { .. } | Self::WrongMinorVersion { .. } | Self::Denied(_) | Self::ClientIdInUse(_) | Self::LayoutTryLater { .. } | Self::SsvDigestMismatch => None,
        }
    }
}

impl<E> From<E> for Nfs4Error<E> {
    fn from(e: E) -> Self {
        Self::Rpc(e)
    }
}

impl<E> Nfs4Error<E> {
    /// True when the server reported trouble of its own instead of a decision
    /// about the request; see [`Nfs4Status::is_transient`].
    pub fn is_transient(&self) -> bool {
        self.nfs_status().is_some_and(Nfs4Status::is_transient)
    }

    /// True for permission denials (expected during credential probing).
    pub fn is_permission_denied(&self) -> bool {
        self.nfs_status().is_some_and(Nfs4Status::is_permission_denied)
    }

    /// True for "not found" errors.
    pub fn is_not_found(&self) -> bool {
        self.nfs_status().is_some_and(Nfs4Status::is_not_found)
    }

    /// True for stale file handle errors.
    pub fn is_stale(&self) -> bool {
        self.nfs_status().is_some_and(Nfs4Status::is_stale)
    }

    /// Extract the NFS status code if this is a protocol-level error.
    pub fn nfs_status(&self) -> Option<Nfs4Status> {
        match self {
            Self::Status(s) | Self::SetattrPartial { status: s, .. } => Some(*s),
            Self::Denied(_) => Some(Nfs4Status::Denied),
            Self::ClientIdInUse(_) => Some(Nfs4Status::ClidInuse),
            Self::LayoutTryLater { .. } => Some(Nfs4Status::LayoutTryLater),
            _ => None,
        }
    }

    /// True when the server is in grace period.
    pub fn is_grace(&self) -> bool {
        self.nfs_status().is_some_and(Nfs4Status::is_grace)
    }

    /// True when the client ID needs re-establishment.
    pub fn is_stale_clientid(&self) -> bool {
        self.nfs_status().is_some_and(Nfs4Status::is_stale_clientid)
    }

    /// True when all state has expired and needs full recovery.
    pub fn is_expired(&self) -> bool {
        self.nfs_status().is_some_and(Nfs4Status::is_expired)
    }

    /// True when the session is gone or this connection is not part of it:
    /// [`recover_session`](Nfs4Client::recover_session) is the remedy.
    pub fn is_session_lost(&self) -> bool {
        self.nfs_status().is_some_and(Nfs4Status::is_session_error)
    }
}

/// Translate a non-zero COMPOUND status into a typed error.
pub(crate) fn check_status<E>(status: u32) -> Result<(), Nfs4Error<E>> {
    if status == 0 { Ok(()) } else { Err(Nfs4Error::Status(Nfs4Status::from_u32(status))) }
}

/// A name or link target for display: UTF-8 where it is, replacement
/// characters where not. What comes back may no longer name the file, so
/// the bytes stay beside it wherever the caller might send the name again.
pub(crate) fn display_name(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw).into_owned()
}

/// Take the result data of the operation at `index`, leaving `None` behind.
pub(crate) fn take(res: &mut CompoundRes, index: usize) -> ResOpData {
    res.results.get_mut(index).map_or_default(|op| std::mem::take(&mut op.data))
}

/// A verifier that no earlier call in this process has used.
///
/// RFC 7530 sec. 16.33 and RFC 8881 sec. 18.35 ask for a verifier that
/// changes when the client restarts. A base taken from the clock and process
/// ID at first use separates processes; the counter separates calls within
/// one.
pub(crate) fn fresh_verifier() -> Verifier4 {
    static BASE: OnceLock<u64> = OnceLock::new();
    static CALLS: AtomicU64 = AtomicU64::new(0);
    let base = *BASE.get_or_init(|| {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        now.as_secs().rotate_left(32) ^ u64::from(now.subsec_nanos()) ^ u64::from(std::process::id()).rotate_left(16)
    });
    base.wrapping_add(CALLS.fetch_add(1, Ordering::Relaxed)).to_be_bytes()
}

// ---------------------------------------------------------------------------
// Session parameters
// ---------------------------------------------------------------------------

/// What a client asks for when it opens an NFSv4.1 or 4.2 session.
///
/// [`SessionParams::new`] fills in what suits a client that wants to read
/// and write files and holds nothing recallable; the fields are public for
/// everything else.
#[derive(Debug, Clone)]
pub struct SessionParams {
    /// The minor version to speak: 4.1 or 4.2.
    pub minor_version: MinorVersion,
    /// The client's name for itself (`co_ownerid`). A server treats two
    /// `EXCHANGE_ID`s with the same owner as the same client.
    pub client_owner: Vec<u8>,
    /// The client's incarnation (`co_verifier`). A new value under the same
    /// owner tells the server the client restarted, and it discards the old
    /// incarnation's state.
    pub client_verifier: Verifier4,
    /// `EXCHGID4_FLAG_*` bits.
    pub exchange_flags: u32,
    /// How the client's state should be protected.
    pub state_protect: StateProtect4A,
    /// The client implementation's name for itself, if it gives one.
    pub impl_id: Option<NfsImplId4>,
    /// `CREATE_SESSION4_FLAG_*` bits.
    pub session_flags: u32,
    /// Limits asked for on the fore channel.
    pub fore_chan: ChannelAttrs4,
    /// Limits offered on the backchannel.
    pub back_chan: ChannelAttrs4,
    /// RPC program number the server is to call back on.
    pub cb_program: u32,
    /// Credentials the client will accept on the backchannel.
    pub cb_sec_parms: Vec<CallbackSecParms4>,
    /// Send `RECLAIM_COMPLETE` once the session exists. A client with
    /// nothing to reclaim must, before it can open or lock anything
    /// (RFC 8881 sec. 18.51.3). A client recovering from a server restart
    /// leaves this off, reclaims its state, and sends
    /// [`reclaim_complete`](Nfs4Client::reclaim_complete) itself.
    pub reclaim_complete: bool,
}

impl SessionParams {
    /// Parameters for a client named `client_owner` speaking
    /// `minor_version`, with a new verifier, no state protection and no
    /// backchannel.
    #[must_use]
    pub fn new(client_owner: impl Into<Vec<u8>>, minor_version: MinorVersion) -> Self {
        Self {
            minor_version,
            client_owner: client_owner.into(),
            client_verifier: fresh_verifier(),
            exchange_flags: 0,
            state_protect: StateProtect4A::None,
            impl_id: None,
            session_flags: 0,
            fore_chan: ChannelAttrs4::default_fore(),
            back_chan: ChannelAttrs4::default_back(),
            cb_program: crate::cb::NFS4_CALLBACK_PROGRAM,
            cb_sec_parms: vec![CallbackSecParms4::AuthNone],
            reclaim_complete: true,
        }
    }

    /// Let the server call back over the session's own connection, on
    /// callback program `cb_program`.
    ///
    /// Without a backchannel a server grants no delegations and no layouts,
    /// since it could not recall them. The transport must then answer the
    /// calls: give it a [`CallbackDispatcher`](crate::cb::CallbackDispatcher)
    /// for the same program number.
    #[must_use]
    pub const fn with_backchannel(mut self, cb_program: u32) -> Self {
        self.session_flags |= CREATE_SESSION4_FLAG_CONN_BACK_CHAN;
        self.cb_program = cb_program;
        self
    }

    /// Ask to use the server as a pNFS metadata server
    /// (`EXCHGID4_FLAG_USE_PNFS_MDS`, RFC 8881 sec. 13.1).
    #[must_use]
    pub const fn for_metadata_server(mut self) -> Self {
        self.exchange_flags = (self.exchange_flags & !EXCHGID4_FLAG_MASK_PNFS) | EXCHGID4_FLAG_USE_PNFS_MDS;
        self
    }

    /// Ask to use the server as a pNFS data server
    /// (`EXCHGID4_FLAG_USE_PNFS_DS`): for the connections a file layout
    /// sends a client to.
    ///
    /// Apply this to the parameters of the metadata server's session
    /// ([`Nfs4Client::session_params`]), so the data server sees the same
    /// client owner and verifier.
    #[must_use]
    pub const fn for_data_server(mut self) -> Self {
        self.exchange_flags = (self.exchange_flags & !EXCHGID4_FLAG_MASK_PNFS) | EXCHGID4_FLAG_USE_PNFS_DS;
        // A data server holds no state of the client's to reclaim.
        self.reclaim_complete = false;
        self
    }
}

/// What `EXCHANGE_ID` returned (`EXCHANGE_ID4resok`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeIdReply {
    /// The client ID.
    pub clientid: u64,
    /// The sequence number for the client ID's first `CREATE_SESSION`.
    pub sequenceid: u32,
    /// `EXCHGID4_FLAG_*` bits the server set, its pNFS roles among them.
    pub flags: u32,
    /// The state protection the server granted.
    pub state_protect: StateProtect4R,
    /// The server's identity, for trunking decisions.
    pub server_owner: ServerOwner4,
    /// The scope within which the server's identifiers are comparable.
    pub server_scope: Vec<u8>,
    /// The server implementation's name for itself, if it gave one.
    pub impl_id: Option<NfsImplId4>,
}

impl ExchangeIdReply {
    /// Whether the client ID was already confirmed by an earlier
    /// `CREATE_SESSION` (`EXCHGID4_FLAG_CONFIRMED_R`).
    #[must_use]
    pub const fn is_confirmed(&self) -> bool {
        self.flags & EXCHGID4_FLAG_CONFIRMED_R != 0
    }

    /// Whether the server acts as a pNFS metadata server (`EXCHGID4_FLAG_USE_PNFS_MDS`).
    #[must_use]
    pub const fn is_pnfs_mds(&self) -> bool {
        self.flags & EXCHGID4_FLAG_USE_PNFS_MDS != 0
    }

    /// Whether the server acts as a pNFS data server (`EXCHGID4_FLAG_USE_PNFS_DS`).
    #[must_use]
    pub const fn is_pnfs_ds(&self) -> bool {
        self.flags & EXCHGID4_FLAG_USE_PNFS_DS != 0
    }

    /// Whether the server acts as a regular non-pNFS server (`EXCHGID4_FLAG_USE_NON_PNFS`).
    #[must_use]
    pub const fn is_non_pnfs(&self) -> bool {
        self.flags & EXCHGID4_FLAG_USE_NON_PNFS != 0
    }

    /// Whether two `EXCHANGE_ID` replies share the same `server_scope`
    /// (RFC 8881 sec. 2.10.5).
    #[must_use]
    pub fn same_server_scope(&self, other: &Self) -> bool {
        self.server_scope == other.server_scope
    }

    /// Whether two connections can share a session (session trunking,
    /// RFC 8881 sec. 2.10.5): equal `clientid`, `server_scope`,
    /// `server_owner.major_id`, and `server_owner.minor_id`.
    #[must_use]
    pub fn can_session_trunk_with(&self, other: &Self) -> bool {
        self.clientid == other.clientid && self.server_scope == other.server_scope && self.server_owner == other.server_owner
    }

    /// Whether two connections can share a client ID with distinct sessions
    /// (client ID trunking, RFC 8881 sec. 2.10.5): equal `clientid`,
    /// `server_scope`, and `server_owner.major_id`.
    #[must_use]
    pub fn can_clientid_trunk_with(&self, other: &Self) -> bool {
        self.clientid == other.clientid && self.server_scope == other.server_scope && self.server_owner.major_id == other.server_owner.major_id
    }
}

/// How [`Nfs4Client::recover_session`] got the client going again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRecovery {
    /// The server still knew the client: a new session under the same
    /// client ID. Opens, locks and delegations are intact.
    SessionReplaced,
    /// The server had forgotten the client, which means it restarted: a new
    /// client ID and session. The client's state is gone from the server
    /// and must be reclaimed before `RECLAIM_COMPLETE`, which this did not
    /// send.
    ClientReplaced,
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// What a session-mode client runs its COMPOUNDs in.
#[derive(Debug)]
struct Bound {
    session: Arc<Nfs41Session>,
    params: SessionParams,
    /// Next `csa_sequence` expected by `CREATE_SESSION` on this client ID
    /// (RFC 8881 sec. 18.35.3 & 18.36.4).
    clientid_sequence: AtomicU32,
}

/// What makes two [`Nfs4Client`]s the same NFSv4 client: the minor version
/// they speak and the session they run in.
#[derive(Debug)]
struct ClientState {
    /// The minor version COMPOUNDs are sent with.
    minorversion: AtomicU32,
    /// The session, from NFSv4.1 on.
    bound: RwLock<Option<Arc<Bound>>>,
    /// Serialises session recovery, so two tasks that both find the session
    /// gone do not each create one.
    recovering: Mutex<()>,
}

/// Client for the NFSv4 service (program 100003, version 4).
///
/// Generic over the transport, so the same client works over a single socket
/// with no policy at all ([`DirectTransport`](onc_rpc_client::DirectTransport)),
/// over a multiplexed one that carries callbacks
/// ([`MuxTransport`](onc_rpc_client::MuxTransport)), or over a pooled,
/// circuit-broken, paced transport.
///
/// NFSv4 has no MOUNT protocol -- the pseudo-filesystem is reached from
/// PUTROOTFH. The client connects directly to the NFS port (default 2049).
///
/// All methods take `&self`, so a client can be shared across tasks behind
/// an `Arc`. In a session, concurrent calls each take a slot of their own,
/// up to the number the server granted; past that they wait their turn.
#[derive(Debug)]
pub struct Nfs4Client<T> {
    transport: T,
    state: Arc<ClientState>,
}

impl<T: RpcTransport> Nfs4Client<T> {
    /// Wrap a transport. The client speaks NFSv4.0 until
    /// [`open_session`](Self::open_session) says otherwise.
    pub fn new(transport: T) -> Self {
        Self { transport, state: Arc::new(ClientState { minorversion: AtomicU32::new(0), bound: RwLock::new(None), recovering: Mutex::new(()) }) }
    }

    /// The same NFSv4 client over another transport.
    ///
    /// The two share the minor version and the session, slot table included,
    /// for as long as either lives: a session opened, recovered or closed
    /// through one is opened, recovered or closed for both. Use it for
    /// another connection to the same server -- a session created without
    /// state protection takes in any connection that sends SEQUENCE on it
    /// (RFC 8881 sec. 2.10.3.1) -- and for the same connection under another
    /// credential.
    pub fn with_transport<U: RpcTransport>(&self, transport: U) -> Nfs4Client<U> {
        Nfs4Client { transport, state: Arc::clone(&self.state) }
    }

    /// Borrow the underlying transport.
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    /// Consume the client and return the transport.
    pub fn into_transport(self) -> T {
        self.transport
    }

    /// The minor version the client is speaking.
    pub fn minor_version(&self) -> MinorVersion {
        MinorVersion::from_u32(self.state.minorversion.load(Ordering::Relaxed)).unwrap_or(MinorVersion::V40)
    }

    /// The session the client is running in, if it has opened one.
    pub fn session(&self) -> Option<Arc<Nfs41Session>> {
        self.bound().map(|b| Arc::clone(&b.session))
    }

    /// The parameters the client's session was opened with.
    ///
    /// A client is one client to every server it talks to: the same owner
    /// and the same verifier. To open a session at a pNFS data server, start
    /// from these ([`SessionParams::for_data_server`]) and not from
    /// [`SessionParams::new`], whose new verifier would tell a server that
    /// is both metadata and data server that the client had restarted, and
    /// cost it every open and lock it holds.
    pub fn session_params(&self) -> Option<SessionParams> {
        self.bound().map(|b| b.params.clone())
    }

    /// Whether the client is running in a session.
    pub(crate) fn in_session(&self) -> bool {
        self.state.bound.read().unwrap_or_else(PoisonError::into_inner).is_some()
    }

    fn bound(&self) -> Option<Arc<Bound>> {
        self.state.bound.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn bind(&self, bound: Option<Bound>, minor: MinorVersion) {
        *self.state.bound.write().unwrap_or_else(PoisonError::into_inner) = bound.map(Arc::new);
        self.state.minorversion.store(minor.as_u32(), Ordering::Relaxed);
    }

    /// Fail unless the client is speaking at least `needs`.
    pub(crate) fn require(&self, needs: MinorVersion) -> Result<(), Nfs4Error<T::Error>> {
        let speaking = self.minor_version();
        if speaking >= needs { Ok(()) } else { Err(Nfs4Error::WrongMinorVersion { needs, speaking }) }
    }

    /// Fail unless the client is speaking NFSv4.0: for the operations that
    /// sessions replaced (RFC 8881 sec. 18).
    pub(crate) fn require_v40(&self) -> Result<(), Nfs4Error<T::Error>> {
        let speaking = self.minor_version();
        if speaking == MinorVersion::V40 { Ok(()) } else { Err(Nfs4Error::WrongMinorVersion { needs: MinorVersion::V40, speaking }) }
    }

    // -----------------------------------------------------------------------
    // NULL and COMPOUND
    // -----------------------------------------------------------------------

    /// `NFSPROC4_NULL` (procedure 0): ping the NFSv4 server without creating
    /// or modifying any state (RFC 7530 sec. 15.1, RFC 8881 sec. 16.1).
    ///
    /// # Errors
    ///
    /// Returns the transport's error if the RPC call fails.
    pub async fn null(&self) -> Result<(), T::Error> {
        let _void: onc_xdr::Void = self.transport.call(NFS4_PROGRAM, NFS4_VERSION, NFS4_PROC_NULL, &onc_xdr::Void).await?;
        Ok(())
    }

    /// Send a COMPOUND containing `ops` and return the full response.
    ///
    /// In NFSv4.0 the operations are sent as given. In a session they are
    /// sent behind a SEQUENCE operation on a free slot, and the SEQUENCE
    /// result is removed from the reply, so `results[i]` answers `ops[i]`
    /// in every version. If the SEQUENCE itself fails -- the session is
    /// gone, say -- the reply has that status and no results.
    ///
    /// No status checking: a non-OK COMPOUND status is in the reply's
    /// `status`, not an error.
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that
    /// decodes.
    pub async fn compound(&self, ops: Vec<ArgOp>) -> Result<CompoundRes, T::Error> {
        self.compound_with_tag(String::new(), ops).await
    }

    /// Like [`compound`](Self::compound), attaching a diagnostic `tag`
    /// echoed back by the server (RFC 7530 sec. 15.2.3).
    ///
    /// # Errors
    ///
    /// As [`compound`](Self::compound).
    pub async fn compound_with_tag(&self, tag: impl Into<String>, ops: Vec<ArgOp>) -> Result<CompoundRes, T::Error> {
        let tag = tag.into();
        match self.bound() {
            None => self.compound_raw_with_tag(tag, self.state.minorversion.load(Ordering::Relaxed), ops).await,
            Some(bound) => self.sequenced(&bound.session, tag, ops).await,
        }
    }

    /// Send a COMPOUND exactly as given: these operations, this minor
    /// version, no SEQUENCE added.
    ///
    /// For the operations that run outside a session (`EXCHANGE_ID`,
    /// `CREATE_SESSION`, `BIND_CONN_TO_SESSION`), and for probing how a
    /// server treats a request a well-behaved client would not send.
    ///
    /// # Errors
    ///
    /// Returns the transport's error when the call gets no reply that
    /// decodes.
    pub async fn compound_raw(&self, minorversion: u32, ops: Vec<ArgOp>) -> Result<CompoundRes, T::Error> {
        self.compound_raw_with_tag(String::new(), minorversion, ops).await
    }

    /// Like [`compound_raw`](Self::compound_raw), with a diagnostic `tag`.
    ///
    /// # Errors
    ///
    /// As [`compound_raw`](Self::compound_raw).
    pub async fn compound_raw_with_tag(&self, tag: impl Into<String>, minorversion: u32, ops: Vec<ArgOp>) -> Result<CompoundRes, T::Error> {
        self.call_compound(&CompoundArgs { tag: tag.into(), minorversion, ops }).await
    }

    /// Send `ops` in `session`: SEQUENCE first, on a slot held for the call.
    async fn sequenced(&self, session: &Nfs41Session, tag: String, ops: Vec<ArgOp>) -> Result<CompoundRes, T::Error> {
        // A reply the server keeps is what makes a lost reply to OPEN or
        // REMOVE recoverable; ask for it when an operation needs it.
        let cachethis = ops.iter().any(ArgOp::is_non_idempotent);
        let minorversion = self.state.minorversion.load(Ordering::Relaxed);
        let mut args = CompoundArgs { tag, minorversion, ops: Vec::with_capacity(ops.len() + 1) };
        // Filled in with the slot's SEQUENCE before each send.
        args.ops.push(ArgOp::Illegal);
        args.ops.extend(ops);

        let mut uncached_retries = 0u8;
        loop {
            let (res, _sequence) = self.on_slot(session, &mut args, cachethis, None).await?;
            // The server took the request for a retransmission of one whose
            // reply it did not keep (RFC 8881 sec. 2.10.6.1.3), which a
            // transport that retransmits can cause. No reply was kept
            // because none was asked for: every operation is safe to run
            // again, so run them, as a new request.
            let uncached = !cachethis && res.results.first().is_some_and(|op| op.nfs_status() == Nfs4Status::RetryUncachedRep);
            if uncached && uncached_retries == 0 {
                uncached_retries += 1;
                continue;
            }
            return Ok(res);
        }
    }

    /// One request on one slot: take a slot, send `args` with its SEQUENCE
    /// in first place, and settle the slot with the reply -- bringing the
    /// slot back in step with the server first, if the reply says it is not.
    ///
    /// `seal`, when given, is shown the SEQUENCE operation each time one is
    /// chosen and may change the operations after it: for an operation
    /// whose arguments depend on the SEQUENCE it is sent behind.
    ///
    /// Returns the reply without its SEQUENCE result, or with the SEQUENCE
    /// failure as its status and no results; and the SEQUENCE result, which
    /// is `ResOpData::None` when SEQUENCE failed.
    pub(crate) async fn on_slot(&self, session: &Nfs41Session, args: &mut CompoundArgs, cachethis: bool, seal: Option<&(dyn Fn(&ArgOp, &mut [ArgOp]) + Send + Sync)>) -> Result<(CompoundRes, ResOpData), T::Error> {
        // If this future is dropped while a call is out, `held` gives the
        // slot back as one whose request may have run.
        let mut held = HeldSlot { session, reservation: session.allocate_slot().await, settled: false };
        loop {
            let res = if held.reservation.is_resync() {
                // SEQUENCE alone: see `session41` for why the request itself
                // must not be what probes an earlier sequence ID.
                let probe = CompoundArgs { tag: String::new(), minorversion: args.minorversion, ops: vec![session.sequence_op(&held.reservation, false)] };
                self.call_compound(&probe).await?
            } else {
                if let Some((first, rest)) = args.ops.split_first_mut() {
                    *first = session.sequence_op(&held.reservation, cachethis);
                    if let Some(seal) = seal {
                        seal(first, rest);
                    }
                }
                self.call_compound(args).await?
            };
            match session.complete(held.reservation, &res) {
                SlotOutcome::Done => {
                    held.settled = true;
                    let mut res = res;
                    // Hand back the caller's operations only.
                    let sequence = if res.results.is_empty() { ResOpData::None } else { res.results.remove(0).data };
                    return Ok((res, sequence));
                },
                SlotOutcome::Resend(next) | SlotOutcome::Resync(next) => held.reservation = next,
                SlotOutcome::Failed(status) => {
                    held.settled = true;
                    return Ok((CompoundRes { status: status.as_u32(), tag: res.tag, results: Vec::new() }, ResOpData::None));
                },
            }
        }
    }

    async fn call_compound(&self, args: &CompoundArgs) -> Result<CompoundRes, T::Error> {
        self.transport.call::<CompoundArgs, CompoundRes>(NFS4_PROGRAM, NFS4_VERSION, NFS4_PROC_COMPOUND, args).await.inspect_err(|e| {
            tracing::debug!(error = %e, minorversion = args.minorversion, "NFSv4 COMPOUND failed");
        })
    }

    /// Run `ops` and fail on a non-OK status.
    pub(crate) async fn run(&self, ops: Vec<ArgOp>) -> Result<CompoundRes, Nfs4Error<T::Error>> {
        let res = self.compound(ops).await?;
        check_status(res.status)?;
        Ok(res)
    }

    // -----------------------------------------------------------------------
    // Sessions (NFSv4.1 and 4.2)
    // -----------------------------------------------------------------------

    /// `EXCHANGE_ID`: introduce the client to the server (RFC 8881
    /// sec. 18.35).
    ///
    /// Runs outside any session, in the minor version `params` names.
    /// [`open_session`](Self::open_session) calls this; call it directly to
    /// read a server's identity without creating anything.
    ///
    /// # Errors
    ///
    /// Returns `Nfs4Error::Rpc` when the call gets no reply that decodes,
    /// `Nfs4Error::Status` when the server refuses, and
    /// `Nfs4Error::MissingResult` when a successful reply lacks its result.
    pub async fn exchange_id(&self, params: &SessionParams) -> Result<ExchangeIdReply, Nfs4Error<T::Error>> {
        let ops = vec![ArgOp::ExchangeId { client_verifier: params.client_verifier, client_ownerid: params.client_owner.clone(), flags: params.exchange_flags, state_protect: params.state_protect.clone(), impl_id: params.impl_id.clone() }];
        let mut res = self.compound_raw(params.minor_version.as_u32(), ops).await?;
        check_status(res.status)?;
        match take(&mut res, 0) {
            ResOpData::ExchangeId { clientid, sequenceid, flags, state_protect, server_owner, server_scope, impl_id } => Ok(ExchangeIdReply { clientid, sequenceid, flags, state_protect, server_owner, server_scope, impl_id }),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// `EXCHANGE_ID` with `EXCHGID4_FLAG_UPD_CONFIRMED_REC_A` to update
    /// confirmed client properties (such as `impl_id` or `SP4_SSV` window)
    /// without discarding existing state (RFC 8881 sec. 18.35.3 Case 6).
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` without a session; otherwise as
    /// [`exchange_id`](Self::exchange_id).
    pub async fn update_exchange_id(&self, params: &SessionParams) -> Result<ExchangeIdReply, Nfs4Error<T::Error>> {
        self.require(MinorVersion::V41)?;
        let mut updated = params.clone();
        updated.exchange_flags |= EXCHGID4_FLAG_UPD_CONFIRMED_REC_A;
        let ops = vec![ArgOp::ExchangeId { client_verifier: updated.client_verifier, client_ownerid: updated.client_owner.clone(), flags: updated.exchange_flags, state_protect: updated.state_protect.clone(), impl_id: updated.impl_id.clone() }];
        let mut res = self.run(ops).await?;
        match take(&mut res, 0) {
            ResOpData::ExchangeId { clientid, sequenceid, flags, state_protect, server_owner, server_scope, impl_id } => Ok(ExchangeIdReply { clientid, sequenceid, flags, state_protect, server_owner, server_scope, impl_id }),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// `CREATE_SESSION`: create a session for a client ID (RFC 8881
    /// sec. 18.36).
    ///
    /// `sequence` is the client ID's own sequence number: the one
    /// `EXCHANGE_ID` returned, one more for each `CREATE_SESSION` since.
    /// The session is returned, not installed; use
    /// [`open_session`](Self::open_session) for the usual case.
    ///
    /// # Errors
    ///
    /// As [`exchange_id`](Self::exchange_id).
    pub async fn create_session(&self, clientid: u64, sequence: u32, params: &SessionParams) -> Result<Nfs41Session, Nfs4Error<T::Error>> {
        let ops = vec![ArgOp::CreateSession { clientid, sequence, flags: params.session_flags, fore_chan: params.fore_chan, back_chan: params.back_chan, cb_program: params.cb_program, sec_parms: params.cb_sec_parms.clone() }];
        let mut res = self.compound_raw(params.minor_version.as_u32(), ops).await?;
        check_status(res.status)?;
        match take(&mut res, 0) {
            ResOpData::CreateSession { sessionid, sequence: echoed_seq, flags, fore_chan, back_chan } => {
                if echoed_seq != sequence {
                    return Err(Nfs4Error::Status(Nfs4Status::SeqMisordered));
                }
                Ok(Nfs41Session::new(clientid, sessionid, flags, fore_chan, back_chan))
            },
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// Open a session and switch the client to it: `EXCHANGE_ID`,
    /// `CREATE_SESSION`, and unless `params` says not to,
    /// `RECLAIM_COMPLETE`.
    ///
    /// From here on every helper runs in the session, in the minor version
    /// `params` names. Returns the session, whose negotiated limits and
    /// status flags a caller may want.
    ///
    /// # Errors
    ///
    /// As [`exchange_id`](Self::exchange_id). On failure the client is left
    /// as it was.
    pub async fn open_session(&self, params: &SessionParams) -> Result<Arc<Nfs41Session>, Nfs4Error<T::Error>> {
        if params.minor_version == MinorVersion::V40 {
            return Err(Nfs4Error::WrongMinorVersion { needs: MinorVersion::V41, speaking: MinorVersion::V40 });
        }
        let id = self.exchange_id(params).await?;
        let session = Arc::new(self.create_session(id.clientid, id.sequenceid, params).await?);
        let before = (self.bound(), self.minor_version());
        self.bind(Some(Bound { session: Arc::clone(&session), params: params.clone(), clientid_sequence: AtomicU32::new(id.sequenceid.wrapping_add(1)) }), params.minor_version);

        if params.reclaim_complete {
            match self.reclaim_complete(false).await {
                // A client ID that outlived its last session has said so
                // already.
                Ok(()) | Err(Nfs4Error::Status(Nfs4Status::CompleteAlready)) => {},
                Err(e) => {
                    *self.state.bound.write().unwrap_or_else(PoisonError::into_inner) = before.0;
                    self.state.minorversion.store(before.1.as_u32(), Ordering::Relaxed);
                    return Err(e);
                },
            }
        }
        Ok(session)
    }

    /// Get a working session again after the server reported the old one
    /// gone ([`Nfs4Error::is_session_lost`]).
    ///
    /// First creates a new session directly under the existing client ID
    /// using the tracked `csa_sequence` (RFC 8881 sec. 2.10.13 & 18.36.4,
    /// since `eir_sequenceid` is undefined for confirmed client IDs per
    /// sec. 18.35.3): if the server still knows the client, nothing else was
    /// lost. If it answers `NFS4ERR_STALE_CLIENTID` it has restarted, and
    /// the client starts over with `EXCHANGE_ID`; the caller then reclaims
    /// what it held and sends [`reclaim_complete`](Self::reclaim_complete).
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` when the client has no session to
    /// recover; otherwise as [`exchange_id`](Self::exchange_id).
    pub async fn recover_session(&self) -> Result<SessionRecovery, Nfs4Error<T::Error>> {
        let Some(bound) = self.bound() else {
            return Err(Nfs4Error::WrongMinorVersion { needs: MinorVersion::V41, speaking: MinorVersion::V40 });
        };
        let params = &bound.params;
        let expected_seq = bound.clientid_sequence.load(Ordering::Relaxed);

        let (session, next_seq, recovery) = match self.create_session(bound.session.clientid(), expected_seq, params).await {
            Ok(session) => (session, expected_seq.wrapping_add(1), SessionRecovery::SessionReplaced),
            Err(Nfs4Error::Status(Nfs4Status::StaleClientid | Nfs4Status::SeqMisordered)) => {
                let id = self.exchange_id(params).await?;
                let recovery = if id.clientid == bound.session.clientid() && id.is_confirmed() { SessionRecovery::SessionReplaced } else { SessionRecovery::ClientReplaced };
                let session = self.create_session(id.clientid, id.sequenceid, params).await?;
                (session, id.sequenceid.wrapping_add(1), recovery)
            },
            Err(e) => return Err(e),
        };
        {
            // Two tasks that both saw the session fail both get here; the
            // second replaces the first's session, which is wasteful and
            // harmless. Holding a lock across the awaits above would not be.
            let _one_at_a_time = self.state.recovering.lock().unwrap_or_else(PoisonError::into_inner);
            self.bind(Some(Bound { session: Arc::new(session), params: params.clone(), clientid_sequence: AtomicU32::new(next_seq) }), params.minor_version);
        }
        Ok(recovery)
    }

    /// `DESTROY_SESSION`, then switch the client back to NFSv4.0 (RFC 8881
    /// sec. 18.37). The client ID stays, with whatever state it holds, until
    /// its lease runs out or [`destroy_clientid`](Self::destroy_clientid).
    ///
    /// If the server refuses with a retryable backchannel/transient error
    /// (`NFS4ERR_BACK_CHAN_BUSY`, `NFS4ERR_CB_PATH_DOWN`, or `NFS4ERR_DELAY`),
    /// the session remains bound so the caller can retry `close_session`. For
    /// all other outcomes the client leaves the session.
    ///
    /// # Errors
    ///
    /// Returns `Nfs4Error::Rpc` or `Nfs4Error::Status`.
    pub async fn close_session(&self) -> Result<(), Nfs4Error<T::Error>> {
        let Some(bound) = self.bound() else {
            return Ok(());
        };
        let minor = bound.params.minor_version.as_u32();
        // Alone in its COMPOUND, DESTROY_SESSION needs no SEQUENCE.
        let res = match self.compound_raw(minor, vec![ArgOp::DestroySession { sessionid: *bound.session.session_id() }]).await {
            Ok(res) => res,
            Err(e) => {
                self.bind(None, MinorVersion::V40);
                return Err(Nfs4Error::Rpc(e));
            },
        };
        let status = Nfs4Status::from_u32(res.status);
        if !matches!(status, Nfs4Status::BackChanBusy | Nfs4Status::CbPathDown | Nfs4Status::Delay) {
            self.bind(None, MinorVersion::V40);
        }
        check_status(res.status)
    }

    /// `DESTROY_SESSION` sent inside the session itself (`SEQUENCE` +
    /// `DESTROY_SESSION`, RFC 8881 sec. 18.37.3), then switch back to NFSv4.0.
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` without a session; otherwise `Rpc` or
    /// `Status`.
    pub async fn destroy_session_in_session(&self) -> Result<(), Nfs4Error<T::Error>> {
        let Some(bound) = self.bound() else {
            return Err(Nfs4Error::WrongMinorVersion { needs: MinorVersion::V41, speaking: MinorVersion::V40 });
        };
        let res = self.compound(vec![ArgOp::DestroySession { sessionid: *bound.session.session_id() }]).await?;
        let status = Nfs4Status::from_u32(res.status);
        if !matches!(status, Nfs4Status::BackChanBusy | Nfs4Status::CbPathDown | Nfs4Status::Delay) {
            self.bind(None, MinorVersion::V40);
        }
        check_status(res.status)
    }

    /// Standalone `DESTROY_SESSION` for an arbitrary `sessionid` (RFC 8881
    /// sec. 18.37), without modifying this client's currently bound session.
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` when `minor_version` is `V40`;
    /// otherwise `Rpc` or `Status`.
    pub async fn destroy_session(&self, sessionid: SessionId4, minor_version: MinorVersion) -> Result<(), Nfs4Error<T::Error>> {
        if minor_version == MinorVersion::V40 {
            return Err(Nfs4Error::WrongMinorVersion { needs: MinorVersion::V41, speaking: MinorVersion::V40 });
        }
        let res = self.compound_raw(minor_version.as_u32(), vec![ArgOp::DestroySession { sessionid }]).await?;
        check_status(res.status)
    }

    /// `DESTROY_CLIENTID`: forget a client ID that has no sessions left
    /// (RFC 8881 sec. 18.50).
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` when `minor_version` is `V40`;
    /// otherwise `Nfs4Error::Rpc` or `Nfs4Error::Status`.
    pub async fn destroy_clientid(&self, clientid: u64, minor_version: MinorVersion) -> Result<(), Nfs4Error<T::Error>> {
        if minor_version == MinorVersion::V40 {
            return Err(Nfs4Error::WrongMinorVersion { needs: MinorVersion::V41, speaking: MinorVersion::V40 });
        }
        let res = self.compound_raw(minor_version.as_u32(), vec![ArgOp::DestroyClientid { clientid }]).await?;
        check_status(res.status)
    }

    /// `BIND_CONN_TO_SESSION`: make this connection part of the session,
    /// for the channels asked (RFC 8881 sec. 18.34).
    ///
    /// Needed when the session was created with state protection, or to
    /// move the backchannel to a new connection. Returns what the server
    /// bound the connection to.
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` without a session; otherwise as
    /// [`exchange_id`](Self::exchange_id).
    pub async fn bind_conn_to_session(&self, dir: ChannelDirFromClient4) -> Result<ChannelDirFromServer4, Nfs4Error<T::Error>> {
        self.bind_conn_to_session_rdma(dir, false).await.map(|(dir, _)| dir)
    }

    /// Like [`bind_conn_to_session`](Self::bind_conn_to_session), also
    /// specifying `use_rdma` and returning `(dir, server_use_rdma)`.
    ///
    /// # Errors
    ///
    /// As [`bind_conn_to_session`](Self::bind_conn_to_session).
    pub async fn bind_conn_to_session_rdma(&self, dir: ChannelDirFromClient4, use_rdma: bool) -> Result<(ChannelDirFromServer4, bool), Nfs4Error<T::Error>> {
        let Some(bound) = self.bound() else {
            return Err(Nfs4Error::WrongMinorVersion { needs: MinorVersion::V41, speaking: MinorVersion::V40 });
        };
        let expected_sid = *bound.session.session_id();
        // Must be the only operation in its COMPOUND: no SEQUENCE.
        let mut res = self.compound_raw(bound.params.minor_version.as_u32(), vec![ArgOp::BindConnToSession { sessionid: expected_sid, dir, use_rdma }]).await?;
        check_status(res.status)?;
        match take(&mut res, 0) {
            ResOpData::BindConnToSession { sessionid, dir, use_rdma } => {
                if sessionid != expected_sid {
                    return Err(Nfs4Error::Status(Nfs4Status::BadSession));
                }
                Ok((dir, use_rdma))
            },
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// `RECLAIM_COMPLETE`: the client has reclaimed all it is going to
    /// (RFC 8881 sec. 18.51).
    ///
    /// For per-filesystem reclaim completion (`one_fs = true`), use
    /// [`reclaim_complete_fs`](Self::reclaim_complete_fs) so a current
    /// filehandle is set via `PUTFH` first.
    ///
    /// # Errors
    ///
    /// Returns `Nfs4Error::Rpc` or `Nfs4Error::Status`;
    /// `NFS4ERR_COMPLETE_ALREADY` when it was sent before.
    pub async fn reclaim_complete(&self, one_fs: bool) -> Result<(), Nfs4Error<T::Error>> {
        self.require(MinorVersion::V41)?;
        self.run(vec![ArgOp::ReclaimComplete { one_fs }]).await.map(drop)
    }

    /// Per-filesystem `RECLAIM_COMPLETE` (`PUTFH(fh)` +
    /// `RECLAIM_COMPLETE(one_fs = true)`, RFC 8881 sec. 18.51.3).
    ///
    /// # Errors
    ///
    /// As [`reclaim_complete`](Self::reclaim_complete).
    pub async fn reclaim_complete_fs(&self, fh: &[u8]) -> Result<(), Nfs4Error<T::Error>> {
        self.require(MinorVersion::V41)?;
        self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::ReclaimComplete { one_fs: true }]).await.map(drop)
    }

    /// Keep the lease alive, and learn what the server has to say.
    ///
    /// In a session this sends SEQUENCE alone, which renews the lease
    /// (RFC 8881 sec. 8.3), and returns the `SEQ4_STATUS_*` bits seen since
    /// they were last read. In NFSv4.0 it sends RENEW for `owner`'s client
    /// ID and returns 0.
    ///
    /// # Errors
    ///
    /// Returns `Nfs4Error::Rpc` or `Nfs4Error::Status`.
    pub async fn renew(&self, owner: &Nfs4Session) -> Result<u32, Nfs4Error<T::Error>> {
        if let Some(bound) = self.bound() {
            let _res = self.run(Vec::new()).await?;
            Ok(bound.session.take_status_flags())
        } else {
            let _res = self.run(vec![ArgOp::Renew { clientid: owner.clientid() }]).await?;
            Ok(0)
        }
    }

    /// The identity to open and lock files under.
    ///
    /// In a session, the session's client ID under `owner_name`, with no
    /// sequence numbers to keep (RFC 8881 sec. 8.13). In NFSv4.0, a client
    /// ID established with SETCLIENTID under `owner_name` and no callback
    /// address; use [`establish`](Self::establish) to give one.
    ///
    /// # Errors
    ///
    /// In NFSv4.0, as [`establish`](Self::establish).
    pub async fn state_owner(&self, owner_name: &str) -> Result<Nfs4Session, Nfs4Error<T::Error>> {
        match self.bound() {
            Some(bound) => Ok(Nfs4Session::for_session(bound.session.clientid(), owner_name.as_bytes())),
            // The unspecified address tells the server there is nowhere to
            // call back, so it will not delegate.
            None => self.establish(owner_name, "0.0.0.0.0.0").await,
        }
    }

    // -----------------------------------------------------------------------
    // Filehandles and lookup
    // -----------------------------------------------------------------------

    /// Retrieve the root file handle bytes via PUTROOTFH + GETFH.
    ///
    /// On success the returned bytes can be used in subsequent PUTFH
    /// operations to avoid re-issuing the PUTROOTFH chain on every call.
    ///
    /// # Errors
    ///
    /// Returns `Nfs4Error::Rpc` when the call gets no reply that decodes,
    /// `Nfs4Error::Status` when the COMPOUND fails with a non-OK status, and
    /// `Nfs4Error::MissingResult` when a successful reply lacks the result
    /// it should carry.
    pub async fn get_root_fh(&self) -> Result<Vec<u8>, Nfs4Error<T::Error>> {
        self.fh_after(vec![ArgOp::Putrootfh]).await
    }

    /// Get the public (WebNFS) file handle via PUTPUBFH + GETFH.
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn get_public_fh(&self) -> Result<Vec<u8>, Nfs4Error<T::Error>> {
        self.fh_after(vec![ArgOp::Putpubfh]).await
    }

    /// Run `ops`, then GETFH, and return the filehandle.
    pub(crate) async fn fh_after(&self, mut ops: Vec<ArgOp>) -> Result<Vec<u8>, Nfs4Error<T::Error>> {
        let at = ops.len();
        ops.push(ArgOp::Getfh);
        let mut res = self.run(ops).await?;
        match take(&mut res, at) {
            ResOpData::Fh(fh) => Ok(fh),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// Navigate to `components` starting from root, return the resulting FH.
    ///
    /// For root (`"/"`) pass an empty slice (`&[] as &[&str]`), or call
    /// [`get_root_fh`](Self::get_root_fh).
    /// For `"/etc"` pass `&["etc"]`.
    /// For `"/etc/nfs"` pass `&["etc", "nfs"]`.
    ///
    /// Each component is sent as the bytes given (see
    /// [`lookup`](Self::lookup)), so a slice of `&str` and a slice of byte
    /// strings both work.
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn lookup_fh(&self, components: &[impl AsRef<[u8]>]) -> Result<Vec<u8>, Nfs4Error<T::Error>> {
        let mut ops = Vec::with_capacity(components.len() + 2);
        ops.push(ArgOp::Putrootfh);
        ops.extend(components.iter().map(|c| ArgOp::Lookup(c.as_ref().to_vec())));
        self.fh_after(ops).await
    }

    /// Navigate to `components` starting from an arbitrary file handle.
    ///
    /// Like `lookup_fh` but uses PUTFH instead of PUTROOTFH, enabling
    /// relative path resolution from a known directory.
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn lookup_from_fh(&self, start_fh: &[u8], components: &[impl AsRef<[u8]>]) -> Result<Vec<u8>, Nfs4Error<T::Error>> {
        if components.is_empty() {
            return Ok(start_fh.to_vec());
        }
        let mut ops = Vec::with_capacity(components.len() + 2);
        ops.push(ArgOp::Putfh(start_fh.to_vec()));
        ops.extend(components.iter().map(|c| ArgOp::Lookup(c.as_ref().to_vec())));
        self.fh_after(ops).await
    }

    /// Look up a single path component and return (`file_handle`,
    /// `file_info`).
    ///
    /// Issues PUTFH + LOOKUP + GETFH + GETATTR in one COMPOUND, avoiding the
    /// two-round-trip cost of a separate `lookup_from_fh` + getattr.
    ///
    /// The name goes out as the bytes given: a `&str`, or the
    /// [`raw_name`](Nfs4DirEntry::raw_name) of a listed entry whose name is
    /// not UTF-8. UTF-8 is the preferred encoding of a name, not a required
    /// one (RFC 7530 sec. 12.4), and a server that keeps names as bytes
    /// matches them octet by octet (sec. 12.8). One that accepts only UTF-8
    /// may answer `NFS4ERR_INVAL` (sec. 12.7).
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn lookup(&self, dir_fh: &[u8], name: &(impl AsRef<[u8]> + ?Sized)) -> Result<(Vec<u8>, Nfs4FileInfo), Nfs4Error<T::Error>> {
        let mut res = self.run(vec![ArgOp::Putfh(dir_fh.to_vec()), ArgOp::Lookup(name.as_ref().to_vec()), ArgOp::Getfh, ArgOp::Getattr(AttrRequest::shell_attrs())]).await?;
        match (take(&mut res, 2), take(&mut res, 3)) {
            (ResOpData::Fh(fh), ResOpData::Getattr(attrs)) => Ok((fh, Nfs4FileInfo::from(*attrs))),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// LOOKUPP -- look up the parent directory (RFC 7530 sec. 16.14).
    ///
    /// Returns the parent directory's file handle.
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn lookupp(&self, fh: &[u8]) -> Result<Vec<u8>, Nfs4Error<T::Error>> {
        self.fh_after(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Lookupp]).await
    }

    /// OPENATTR -- open the named-attribute directory (RFC 7530
    /// sec. 16.17).
    ///
    /// Returns the named-attribute directory's file handle. Named attributes
    /// are then read and written like files in that directory.
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn openattr(&self, fh: &[u8], createdir: bool) -> Result<Vec<u8>, Nfs4Error<T::Error>> {
        self.fh_after(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Openattr { createdir }]).await
    }

    // -----------------------------------------------------------------------
    // Attributes
    // -----------------------------------------------------------------------

    /// Get the attributes a file listing shows for a file handle.
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn getattr(&self, fh: &[u8]) -> Result<Nfs4FileInfo, Nfs4Error<T::Error>> {
        self.getattr_request(fh, AttrRequest::shell_attrs()).await.map(Nfs4FileInfo::from)
    }

    /// Get the attributes `request` names for a file handle.
    ///
    /// The reply may hold fewer than were asked for: a server leaves out
    /// what it does not support. Attributes without a field of their own
    /// are in [`Fattr4Decoded::other`].
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn getattr_request(&self, fh: &[u8], request: AttrRequest) -> Result<Fattr4Decoded, Nfs4Error<T::Error>> {
        let mut res = self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Getattr(request)]).await?;
        match take(&mut res, 1) {
            ResOpData::Getattr(attrs) => Ok(*attrs),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// The server's largest READ and WRITE for the filesystem holding `fh`,
    /// in bytes (`maxread` and `maxwrite`, RFC 7530 sec. 5.8.2.16-17).
    ///
    /// Either is `None` when the server does not report it.
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn transfer_limits(&self, fh: &[u8]) -> Result<(Option<u64>, Option<u64>), Nfs4Error<T::Error>> {
        let attrs = self.getattr_request(fh, AttrRequest::transfer_limits()).await?;
        Ok((attrs.maxread, attrs.maxwrite))
    }

    /// Set attributes on a file (RFC 7530 sec. 16.32).
    ///
    /// Build `attrs` with [`Fattr4::from_attrs`]. `stateid` matters when
    /// setting the size of a file the client has open; otherwise pass
    /// [`Stateid4::ANONYMOUS`]. Returns the bitmap of attributes the server
    /// actually set.
    ///
    /// On failure, returns [`Nfs4Error::SetattrPartial`] carrying the
    /// `attrsset` bitmap of any attributes applied before the error (RFC 7530
    /// sec. 16.32.2).
    ///
    /// # Errors
    ///
    /// [`Nfs4Error::SetattrPartial`] when `SETATTR` fails with an `attrsset`
    /// bitmap; otherwise as [`get_root_fh`](Self::get_root_fh).
    pub async fn setattr(&self, fh: &[u8], stateid: Stateid4, attrs: Fattr4) -> Result<Vec<u32>, Nfs4Error<T::Error>> {
        let mut res = self.compound(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Setattr { stateid, obj_attributes: attrs }]).await?;
        if res.status != 0 {
            if let ResOpData::Bitmap(attrsset) = take(&mut res, 1) {
                return Err(Nfs4Error::SetattrPartial { status: Nfs4Status::from_u32(res.status), attrsset });
            }
            check_status(res.status)?;
        }
        match take(&mut res, 1) {
            ResOpData::Bitmap(words) => Ok(words),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// NVERIFY -- succeed only if the attributes differ from the object's
    /// (RFC 7530 sec. 16.15).
    ///
    /// # Errors
    ///
    /// `Nfs4Error::Status(Same)` when they match; otherwise as
    /// [`get_root_fh`](Self::get_root_fh).
    pub async fn nverify(&self, fh: &[u8], attrs: Fattr4) -> Result<(), Nfs4Error<T::Error>> {
        self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Nverify { obj_attributes: attrs }]).await.map(drop)
    }

    /// VERIFY -- succeed only if the attributes match the object's
    /// (RFC 7530 sec. 16.35).
    ///
    /// # Errors
    ///
    /// `Nfs4Error::Status(NotSame)` when they differ; otherwise as
    /// [`get_root_fh`](Self::get_root_fh).
    pub async fn verify(&self, fh: &[u8], attrs: Fattr4) -> Result<(), Nfs4Error<T::Error>> {
        self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Verify { obj_attributes: attrs }]).await.map(drop)
    }

    /// Check access rights on a file handle (RFC 7530 sec. 16.1).
    ///
    /// Returns `(supported, access)` bitmasks. `supported` indicates which
    /// bits the server can reliably check; `access` indicates which of the
    /// requested rights the caller actually has. The answer is advisory:
    /// what the operation itself does is what counts.
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn access(&self, fh: &[u8], mask: u32) -> Result<(u32, u32), Nfs4Error<T::Error>> {
        let mut res = self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Access { access: mask }]).await?;
        match take(&mut res, 1) {
            ResOpData::Access { supported, access } => Ok((supported, access)),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// Query supported auth flavors for a named child (RFC 7530
    /// sec. 16.31).
    ///
    /// Each entry carries the auth flavor and, for RPCSEC_GSS, the mechanism
    /// OID and service level.
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn secinfo(&self, dir_fh: &[u8], name: &(impl AsRef<[u8]> + ?Sized)) -> Result<Vec<SecInfoEntry>, Nfs4Error<T::Error>> {
        let mut res = self.run(vec![ArgOp::Putfh(dir_fh.to_vec()), ArgOp::Secinfo(name.as_ref().to_vec())]).await?;
        match take(&mut res, 1) {
            ResOpData::SecFlavors(entries) => Ok(entries),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    // -----------------------------------------------------------------------
    // Directories
    // -----------------------------------------------------------------------

    /// List directory entries for the directory at `dir_fh`, for display.
    ///
    /// Returns entry names excluding `"."` and `".."`. Requests no inline
    /// attributes (`AttrRequest::empty`) to keep the response compact.
    ///
    /// A name that is not UTF-8 has its invalid bytes replaced, so it may
    /// not name the entry any more; use
    /// [`list_dir_raw`](Self::list_dir_raw) to get the names as sent.
    ///
    /// Pages through the whole directory (RFC 7530 sec. 16.24), stopping at
    /// `eof`, an empty page, a cookie that does not advance, or one million
    /// raw entries -- the server is untrusted, so `eof` cannot be the only
    /// exit.
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn list_dir(&self, dir_fh: &[u8]) -> Result<Vec<String>, Nfs4Error<T::Error>> {
        Ok(self.list_dir_raw(dir_fh).await?.iter().map(|name| display_name(name)).collect())
    }

    /// List directory entries for the directory at `dir_fh`, each name as
    /// the bytes the server sent.
    ///
    /// Like [`list_dir`](Self::list_dir), without the conversion to text:
    /// these are the names to pass back to [`lookup`](Self::lookup),
    /// [`remove`](Self::remove) or [`rename`](Self::rename).
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn list_dir_raw(&self, dir_fh: &[u8]) -> Result<Vec<Vec<u8>>, Nfs4Error<T::Error>> {
        let mut names = Vec::new();
        self.readdir_pages(dir_fh, 4096, DEFAULT_DIR_PAGE, &AttrRequest::empty(), None, |e| names.push(e.name)).await?;
        Ok(names)
    }

    /// Single-page `READDIR` (RFC 7530 sec. 16.24).
    ///
    /// Returns `(entries, server_cookieverf, eof)` without filtering `"."` or
    /// `".."` so callers can paginate manually with custom `dircount`,
    /// `maxcount`, and `attr_request`.
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn readdir(&self, dir_fh: &[u8], cookie: u64, cookieverf: Verifier4, dircount: u32, maxcount: u32, attr_request: AttrRequest) -> Result<(Vec<DirEntry4>, Verifier4, bool), Nfs4Error<T::Error>> {
        let mut res = self.run(vec![ArgOp::Putfh(dir_fh.to_vec()), ArgOp::Readdir { cookie, cookieverf, dircount, maxcount, attr_request }]).await?;
        match take(&mut res, 1) {
            ResOpData::Readdir { cookieverf, entries, eof } => Ok((entries, cookieverf, eof)),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// List every directory entry with caller-chosen attributes, paging to
    /// `eof` with the same loop guards as [`list_dir`](Self::list_dir).
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn readdir_with_attrs(&self, dir_fh: &[u8], attr_request: AttrRequest) -> Result<Vec<DirEntry4>, Nfs4Error<T::Error>> {
        let mut entries = Vec::new();
        self.readdir_pages(dir_fh, 8192, DEFAULT_DIR_PAGE, &attr_request, None, |e| entries.push(e)).await?;
        Ok(entries)
    }

    /// List directory entries with inline attributes and file handles.
    ///
    /// The NFSv4 equivalent of NFSv3 READDIRPLUS. Each entry asks for the
    /// shell attributes plus `FATTR4_FILEHANDLE`, so [`Nfs4DirEntry::fh`] is
    /// filled whenever the server returns the handle and no per-entry LOOKUP
    /// is needed. Pages to the end of the directory with the same bounds as
    /// [`list_dir`](Self::list_dir).
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn readdir_plus(&self, dir_fh: &[u8]) -> Result<Vec<Nfs4DirEntry>, Nfs4Error<T::Error>> {
        let mut entries = Vec::new();
        self.readdir_pages(dir_fh, 8192, DEFAULT_DIR_PAGE, &AttrRequest::shell_attrs_with_fh(), None, |e| entries.push(plus_entry(e))).await?;
        Ok(entries)
    }

    /// List a directory together with its own attributes and its parent:
    /// what a listing shows as `.` and `..`, which READDIR leaves out
    /// (RFC 7530 sec. 16.24.4).
    ///
    /// One COMPOUND asks for all of it -- `GETATTR`, the first `READDIR`
    /// page, then `LOOKUPP`, `GETFH` and `GETATTR` -- so a directory that
    /// fits in a page costs one round trip. `page` is the reply size asked
    /// for per `READDIR` (`maxcount`): a long directory is listed in fewer
    /// round trips with a larger one. In a session it is kept under the
    /// reply size the session allows.
    ///
    /// At the top of the server's namespace `LOOKUPP` fails and
    /// [`DirListing::parent`] is `None`; the listing is not affected, because
    /// the operations before it have already answered.
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn list_dir_around(&self, dir_fh: &[u8], page: u32) -> Result<DirListing, Nfs4Error<T::Error>> {
        const READDIR_AT: usize = 2;
        let mut maxcount = self.readdir_maxcount(page);
        let attr_request = AttrRequest::shell_attrs_with_fh();
        let (mut res, dircount) = loop {
            let dircount = maxcount / DIRCOUNT_SHARE;
            let ops = vec![ArgOp::Putfh(dir_fh.to_vec()), ArgOp::Getattr(AttrRequest::shell_attrs()), ArgOp::Readdir { cookie: 0, cookieverf: [0; 8], dircount, maxcount, attr_request: attr_request.clone() }, ArgOp::Lookupp, ArgOp::Getfh, ArgOp::Getattr(AttrRequest::shell_attrs())];
            let res = self.compound(ops).await?;
            // Only what ran up to the listing decides: a status on LOOKUPP
            // or after it leaves the listing as it is.
            if res.results.len() > READDIR_AT && res.results.get(READDIR_AT).is_some_and(|op| op.status == 0) {
                break (res, dircount);
            }
            // A server that finds the page too large for the reply is asked
            // again for the size every server is known to take.
            if maxcount > DEFAULT_DIR_PAGE && matches!(res.nfs_status(), Nfs4Status::RepTooBig | Nfs4Status::RepTooBigToCache | Nfs4Status::Resource) {
                maxcount = DEFAULT_DIR_PAGE;
                continue;
            }
            check_status(res.status)?;
            return Err(Nfs4Error::MissingResult);
        };
        let this = match take(&mut res, 1) {
            ResOpData::Getattr(attrs) => Some(Nfs4FileInfo::from(*attrs)),
            _ => None,
        };
        let ResOpData::Readdir { cookieverf, entries: first, eof } = take(&mut res, READDIR_AT) else {
            return Err(Nfs4Error::MissingResult);
        };
        let parent = match take(&mut res, 4) {
            ResOpData::Fh(fh) => Some((
                fh,
                match take(&mut res, 5) {
                    ResOpData::Getattr(attrs) => Some(Nfs4FileInfo::from(*attrs)),
                    _ => None,
                },
            )),
            _ => None,
        };
        let mut entries = Vec::with_capacity(first.len());
        self.readdir_pages(dir_fh, dircount, maxcount, &attr_request, Some((cookieverf, first, eof)), |e| entries.push(plus_entry(e))).await?;
        Ok(DirListing { this, parent, entries })
    }

    /// The `maxcount` to send for a READDIR page of `page` bytes: in a
    /// session, no more than fits in the largest reply the session allows
    /// beside the other operations of the COMPOUND.
    fn readdir_maxcount(&self, page: u32) -> u32 {
        // SEQUENCE, PUTFH, two GETATTRs, LOOKUPP and GETFH come to well
        // under this.
        const BESIDE_READDIR: u32 = 8192;
        let limit = self.bound().map_or(u32::MAX, |bound| bound.session.fore_chan().maxresponsesize.saturating_sub(BESIDE_READDIR));
        page.min(limit).max(MIN_DIR_PAGE)
    }

    /// Run READDIR to the end of the directory, handing each entry other
    /// than `"."` and `".."` to `each`.
    ///
    /// NFSv4 READDIR is paginated (RFC 7530 sec. 16.24): a directory larger
    /// than `maxcount` is returned across multiple calls, each ending with
    /// `eof=false`, and the client must resume from the last entry's cookie,
    /// echoing the server's cookie verifier so it can detect a directory
    /// that changed between pages.
    ///
    /// The server is untrusted, so `eof` is not the only exit: the loop also
    /// stops on an empty page, on a reserved (`0..=2`) or repeated cookie,
    /// and after [`MAX_READDIR_ENTRIES`] raw entries. It counts raw entries
    /// rather than the ones handed on, because a hostile server can send
    /// pages of nothing but `"."` and `".."` with a cycling cookie.
    ///
    /// `first` is a first page the caller already has, with its verifier
    /// and end-of-directory flag: the paging goes on from it.
    async fn readdir_pages(&self, dir_fh: &[u8], dircount: u32, maxcount: u32, attr_request: &AttrRequest, mut first: Option<(Verifier4, Vec<DirEntry4>, bool)>, mut each: impl FnMut(DirEntry4) + Send) -> Result<(), Nfs4Error<T::Error>> {
        let mut raw_seen: usize = 0;
        let mut cookie: u64 = 0;
        let mut seen_cookies: HashSet<u64> = HashSet::new();
        // RFC 7530 sec. 16.24: the first call sends a zero verifier.
        let mut cookieverf: Verifier4 = [0; 8];
        loop {
            let (server_verf, entries, eof) = if let Some(page) = first.take() {
                page
            } else {
                let mut res = self.run(vec![ArgOp::Putfh(dir_fh.to_vec()), ArgOp::Readdir { cookie, cookieverf, dircount, maxcount, attr_request: attr_request.clone() }]).await?;
                let ResOpData::Readdir { cookieverf: server_verf, entries, eof } = take(&mut res, 1) else {
                    return Err(Nfs4Error::MissingResult);
                };
                (server_verf, entries, eof)
            };
            cookieverf = server_verf;
            // An empty page leaves no cookie to resume from.
            let Some(last_cookie) = entries.last().map(|e| e.cookie) else {
                break;
            };
            raw_seen = raw_seen.saturating_add(entries.len());
            entries.into_iter().filter(|e| e.name != b"." && e.name != b"..").for_each(&mut each);
            if eof {
                break;
            }
            if raw_seen >= MAX_READDIR_ENTRIES {
                tracing::warn!(count = raw_seen, "NFSv4 READDIR hit entry cap; directory listing truncated");
                break;
            }
            // RFC 7530 sec. 16.24.4: cookies 0, 1, and 2 are reserved; also
            // break on any previously seen cookie to prevent multi-page cycles.
            if last_cookie <= 2 || !seen_cookies.insert(last_cookie) {
                break;
            }
            cookie = last_cookie;
        }
        Ok(())
    }

    /// Create a directory (RFC 7530 sec. 16.4).
    ///
    /// Returns `(new_dir_fh, change_info)`. Uses empty initial attributes;
    /// the server applies its default mode.
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn mkdir(&self, dir_fh: &[u8], name: &(impl AsRef<[u8]> + ?Sized)) -> Result<(Vec<u8>, ChangeInfo4), Nfs4Error<T::Error>> {
        self.create(dir_fh, name, CreateType4::Dir, Fattr4::default()).await
    }

    /// Create a directory with explicit initial attributes (`createattrs`).
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn mkdir_with_attrs(&self, dir_fh: &[u8], name: &(impl AsRef<[u8]> + ?Sized), attrs: Fattr4) -> Result<(Vec<u8>, ChangeInfo4), Nfs4Error<T::Error>> {
        self.create(dir_fh, name, CreateType4::Dir, attrs).await
    }

    /// Create a symbolic link (RFC 7530 sec. 16.4).
    ///
    /// Returns `(new_fh, change_info)`. Uses empty initial attributes.
    ///
    /// The target is stored as the bytes given: a link's contents are
    /// opaque to the server and need not be UTF-8 (RFC 7530 sec. 12.4).
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn symlink(&self, dir_fh: &[u8], name: &(impl AsRef<[u8]> + ?Sized), target: &(impl AsRef<[u8]> + ?Sized)) -> Result<(Vec<u8>, ChangeInfo4), Nfs4Error<T::Error>> {
        self.create(dir_fh, name, CreateType4::Lnk(target.as_ref().to_vec()), Fattr4::default()).await
    }

    /// Create a symbolic link with explicit initial attributes (`createattrs`).
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn symlink_with_attrs(&self, dir_fh: &[u8], name: &(impl AsRef<[u8]> + ?Sized), target: &(impl AsRef<[u8]> + ?Sized), attrs: Fattr4) -> Result<(Vec<u8>, ChangeInfo4), Nfs4Error<T::Error>> {
        self.create(dir_fh, name, CreateType4::Lnk(target.as_ref().to_vec()), attrs).await
    }

    /// CREATE -- create anything but a regular file: a directory, a
    /// symbolic link, a device node, a socket or a FIFO (RFC 7530
    /// sec. 16.4). Regular files are created by OPEN.
    ///
    /// Returns `(new_fh, change_info)`.
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn create(&self, dir_fh: &[u8], name: &(impl AsRef<[u8]> + ?Sized), objtype: CreateType4, attrs: Fattr4) -> Result<(Vec<u8>, ChangeInfo4), Nfs4Error<T::Error>> {
        self.create_with_attrset(dir_fh, name, objtype, attrs).await.map(|(fh, cinfo, _)| (fh, cinfo))
    }

    /// Like [`create`](Self::create), also returning the `attrset` bitmap of
    /// creation attributes applied by the server.
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn create_with_attrset(&self, dir_fh: &[u8], name: &(impl AsRef<[u8]> + ?Sized), objtype: CreateType4, attrs: Fattr4) -> Result<(Vec<u8>, ChangeInfo4, Vec<u32>), Nfs4Error<T::Error>> {
        let mut res = self.run(vec![ArgOp::Putfh(dir_fh.to_vec()), ArgOp::Create { objtype, objname: name.as_ref().to_vec(), createattrs: attrs }, ArgOp::Getfh]).await?;
        match (take(&mut res, 1), take(&mut res, 2)) {
            (ResOpData::Create { cinfo, attrset }, ResOpData::Fh(fh)) => Ok((fh, cinfo, attrset)),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// Remove a filesystem object by name (RFC 7530 sec. 16.26).
    ///
    /// Returns the directory's change info (before/after the removal).
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn remove(&self, dir_fh: &[u8], name: &(impl AsRef<[u8]> + ?Sized)) -> Result<ChangeInfo4, Nfs4Error<T::Error>> {
        let mut res = self.run(vec![ArgOp::Putfh(dir_fh.to_vec()), ArgOp::Remove { target: name.as_ref().to_vec() }]).await?;
        match take(&mut res, 1) {
            ResOpData::ChangeInfo(ci) => Ok(ci),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// Rename a filesystem object (RFC 7530 sec. 16.27).
    ///
    /// Uses PUTFH(src) + SAVEFH + PUTFH(dst) + RENAME to reference both
    /// directories in a single COMPOUND. Returns `(source_change,
    /// target_change)`.
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn rename(&self, src_dir_fh: &[u8], oldname: &(impl AsRef<[u8]> + ?Sized), dst_dir_fh: &[u8], newname: &(impl AsRef<[u8]> + ?Sized)) -> Result<(ChangeInfo4, ChangeInfo4), Nfs4Error<T::Error>> {
        let mut res = self.run(vec![ArgOp::Putfh(src_dir_fh.to_vec()), ArgOp::Savefh, ArgOp::Putfh(dst_dir_fh.to_vec()), ArgOp::Rename { oldname: oldname.as_ref().to_vec(), newname: newname.as_ref().to_vec() }]).await?;
        match take(&mut res, 3) {
            ResOpData::RenameInfo { source, target } => Ok((source, target)),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// Create a hard link (RFC 7530 sec. 16.9).
    ///
    /// Saved FH is the source object, current FH is the target directory.
    /// Returns the target directory's change info.
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn link(&self, src_fh: &[u8], dir_fh: &[u8], newname: &(impl AsRef<[u8]> + ?Sized)) -> Result<ChangeInfo4, Nfs4Error<T::Error>> {
        let mut res = self.run(vec![ArgOp::Putfh(src_fh.to_vec()), ArgOp::Savefh, ArgOp::Putfh(dir_fh.to_vec()), ArgOp::Link { newname: newname.as_ref().to_vec() }]).await?;
        match take(&mut res, 3) {
            ResOpData::ChangeInfo(ci) => Ok(ci),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    // -----------------------------------------------------------------------
    // Reading and writing by stateid
    // -----------------------------------------------------------------------

    /// Read symbolic link target (RFC 7530 sec. 16.25), for display.
    ///
    /// A target that is not UTF-8 has its invalid bytes replaced; use
    /// [`readlink_raw`](Self::readlink_raw) to get it as sent.
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn readlink(&self, fh: &[u8]) -> Result<String, Nfs4Error<T::Error>> {
        Ok(display_name(&self.readlink_raw(fh).await?))
    }

    /// Read symbolic link target as the bytes the server sent.
    ///
    /// `linktext4` is opaque: the server stores a link's contents without
    /// interpreting them, and they need not be UTF-8 (RFC 7530 sec. 12.4).
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn readlink_raw(&self, fh: &[u8]) -> Result<Vec<u8>, Nfs4Error<T::Error>> {
        let mut res = self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Readlink]).await?;
        match take(&mut res, 1) {
            ResOpData::Readlink(target) => Ok(target),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// Read a chunk of file data from `file_fh` at `offset`, without
    /// opening the file.
    ///
    /// Returns `(data, eof)`. Uses the anonymous stateid (all zeros,
    /// RFC 7530 sec. 9.1.4.3), which most servers accept for a read that
    /// conflicts with no lock.
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn read_chunk(&self, file_fh: &[u8], offset: u64, count: u32) -> Result<(Vec<u8>, bool), Nfs4Error<T::Error>> {
        self.read_at(file_fh, Stateid4::ANONYMOUS, offset, count).await
    }

    /// READ with a stateid of the caller's choosing (RFC 7530 sec. 16.23).
    ///
    /// Returns `(data, eof)`. The stateid may be an open, lock or delegation
    /// stateid or a special one; on a pNFS data server it is the stateid
    /// the metadata server issued (RFC 8881 sec. 13.9.1).
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn read_at(&self, fh: &[u8], stateid: Stateid4, offset: u64, count: u32) -> Result<(Vec<u8>, bool), Nfs4Error<T::Error>> {
        let mut res = self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Read { stateid, offset, count }]).await?;
        match take(&mut res, 1) {
            ResOpData::Read { eof, data } => Ok((data, eof)),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// WRITE with a stateid of the caller's choosing (RFC 7530
    /// sec. 16.36).
    ///
    /// Returns `(count, committed, writeverf)`: the bytes the server took,
    /// which may be fewer than given; how durably it wrote them; and the
    /// write verifier, which changes if the server loses unstable data.
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn write_at(&self, fh: &[u8], stateid: Stateid4, offset: u64, stable: StableHow4, data: &[u8]) -> Result<(u32, StableHow4, Verifier4), Nfs4Error<T::Error>> {
        let mut res = self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Write { stateid, offset, stable, data: data.to_vec() }]).await?;
        match take(&mut res, 1) {
            ResOpData::WriteRes { count, committed, writeverf } => Ok((count, committed, writeverf)),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// Commit cached data to stable storage (RFC 7530 sec. 16.3).
    ///
    /// Returns the 8-byte write verifier. If it differs from the one the
    /// WRITEs returned, the server restarted in between and the unstable
    /// data must be written again.
    ///
    /// # Errors
    ///
    /// As [`get_root_fh`](Self::get_root_fh).
    pub async fn commit(&self, fh: &[u8], offset: u64, count: u32) -> Result<Verifier4, Nfs4Error<T::Error>> {
        let mut res = self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Commit { offset, count }]).await?;
        match take(&mut res, 1) {
            ResOpData::CommitVerf(verf) => Ok(verf),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// The session ID, when the client has a session.
    pub fn session_id(&self) -> Option<SessionId4> {
        self.bound().map(|b| *b.session.session_id())
    }
}

/// A slot held for a call in flight. If the call's future is dropped before
/// the reply is accounted for, the slot is given back as one whose request
/// may have run.
struct HeldSlot<'a> {
    session: &'a Nfs41Session,
    reservation: SlotReservation,
    /// The session has accounted for the reply and taken the slot back.
    settled: bool,
}

impl Drop for HeldSlot<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.session.abandon(self.reservation);
        }
    }
}

#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;
