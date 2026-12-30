//! COMPOUND requests: every operation's arguments and their encoding.
//!
//! [`ArgOp`] has one variant per operation of NFSv4.0 ([RFC 7530] sec. 16),
//! NFSv4.1 ([RFC 8881] sec. 18), NFSv4.2 ([RFC 7862] sec. 15), the extended
//! attribute extension ([RFC 8276] sec. 8.4) and `LAYOUT_WCC` ([RFC 9766]
//! sec. 3). Each variant's fields
//! are the fields of the RFC's `<OP>4args` structure, in the RFC's order.
//!
//! [RFC 7530]: https://www.rfc-editor.org/rfc/rfc7530
//! [RFC 8881]: https://www.rfc-editor.org/rfc/rfc8881
//! [RFC 7862]: https://www.rfc-editor.org/rfc/rfc7862
//! [RFC 8276]: https://www.rfc-editor.org/rfc/rfc8276
//! [RFC 9766]: https://www.rfc-editor.org/rfc/rfc9766

use std::io::Write;

use onc_xdr::Pack;

use crate::wire::{AttrRequest, CreateType4, Fattr4, LockOwner4, LockType4, Locker4, NfsTime4, OpenClaim4, OpenFlag4, OpenOwner4, StableHow4, Stateid4, Verifier4};
use crate::wire_v41::{CallbackSecParms4, ChannelAttrs4, ChannelDirFromClient4, DelegClaim4, DeviceId4, LayoutIoMode4, LayoutReturn4, LayoutType4, LayoutUpdate4, NfsImplId4, SessionId4, StateProtect4A};
use crate::wire_v42::{AppDataBlock4, DataContent4, DeviceError4, IoInfo4, Netloc4, SetxattrOption4};
use crate::xdr::{Enc, counted_size};

// ---------------------------------------------------------------------------
// Operation numbers (`nfs_opnum4`)
// ---------------------------------------------------------------------------

/// ACCESS (RFC 7530 sec. 16.1).
pub const OP_ACCESS: u32 = 3;
/// CLOSE (RFC 7530 sec. 16.2).
pub const OP_CLOSE: u32 = 4;
/// COMMIT (RFC 7530 sec. 16.3).
pub const OP_COMMIT: u32 = 5;
/// CREATE (RFC 7530 sec. 16.4).
pub const OP_CREATE: u32 = 6;
/// DELEGPURGE (RFC 7530 sec. 16.5).
pub const OP_DELEGPURGE: u32 = 7;
/// DELEGRETURN (RFC 7530 sec. 16.6).
pub const OP_DELEGRETURN: u32 = 8;
/// GETATTR (RFC 7530 sec. 16.7).
pub const OP_GETATTR: u32 = 9;
/// GETFH (RFC 7530 sec. 16.8).
pub const OP_GETFH: u32 = 10;
/// LINK (RFC 7530 sec. 16.9).
pub const OP_LINK: u32 = 11;
/// LOCK (RFC 7530 sec. 16.10).
pub const OP_LOCK: u32 = 12;
/// LOCKT (RFC 7530 sec. 16.11).
pub const OP_LOCKT: u32 = 13;
/// LOCKU (RFC 7530 sec. 16.12).
pub const OP_LOCKU: u32 = 14;
/// LOOKUP (RFC 7530 sec. 16.13).
pub const OP_LOOKUP: u32 = 15;
/// LOOKUPP (RFC 7530 sec. 16.14).
pub const OP_LOOKUPP: u32 = 16;
/// NVERIFY (RFC 7530 sec. 16.15).
pub const OP_NVERIFY: u32 = 17;
/// OPEN (RFC 7530 sec. 16.16).
pub const OP_OPEN: u32 = 18;
/// OPENATTR (RFC 7530 sec. 16.17).
pub const OP_OPENATTR: u32 = 19;
/// `OPEN_CONFIRM` (RFC 7530 sec. 16.18). Not part of NFSv4.1.
pub const OP_OPEN_CONFIRM: u32 = 20;
/// `OPEN_DOWNGRADE` (RFC 7530 sec. 16.19).
pub const OP_OPEN_DOWNGRADE: u32 = 21;
/// PUTFH (RFC 7530 sec. 16.20).
pub const OP_PUTFH: u32 = 22;
/// PUTPUBFH (RFC 7530 sec. 16.21).
pub const OP_PUTPUBFH: u32 = 23;
/// PUTROOTFH (RFC 7530 sec. 16.22).
pub const OP_PUTROOTFH: u32 = 24;
/// READ (RFC 7530 sec. 16.23).
pub const OP_READ: u32 = 25;
/// READDIR (RFC 7530 sec. 16.24).
pub const OP_READDIR: u32 = 26;
/// READLINK (RFC 7530 sec. 16.25).
pub const OP_READLINK: u32 = 27;
/// REMOVE (RFC 7530 sec. 16.26).
pub const OP_REMOVE: u32 = 28;
/// RENAME (RFC 7530 sec. 16.27).
pub const OP_RENAME: u32 = 29;
/// RENEW (RFC 7530 sec. 16.28). Not part of NFSv4.1.
pub const OP_RENEW: u32 = 30;
/// RESTOREFH (RFC 7530 sec. 16.29).
pub const OP_RESTOREFH: u32 = 31;
/// SAVEFH (RFC 7530 sec. 16.30).
pub const OP_SAVEFH: u32 = 32;
/// SECINFO (RFC 7530 sec. 16.31).
pub const OP_SECINFO: u32 = 33;
/// SETATTR (RFC 7530 sec. 16.32).
pub const OP_SETATTR: u32 = 34;
/// SETCLIENTID (RFC 7530 sec. 16.33). Not part of NFSv4.1.
pub const OP_SETCLIENTID: u32 = 35;
/// `SETCLIENTID_CONFIRM` (RFC 7530 sec. 16.34). Not part of NFSv4.1.
pub const OP_SETCLIENTID_CONFIRM: u32 = 36;
/// VERIFY (RFC 7530 sec. 16.35).
pub const OP_VERIFY: u32 = 37;
/// WRITE (RFC 7530 sec. 16.36).
pub const OP_WRITE: u32 = 38;
/// `RELEASE_LOCKOWNER` (RFC 7530 sec. 16.37). Not part of NFSv4.1.
pub const OP_RELEASE_LOCKOWNER: u32 = 39;

/// `BACKCHANNEL_CTL` (RFC 8881 sec. 18.33).
pub const OP_BACKCHANNEL_CTL: u32 = 40;
/// `BIND_CONN_TO_SESSION` (RFC 8881 sec. 18.34).
pub const OP_BIND_CONN_TO_SESSION: u32 = 41;
/// `EXCHANGE_ID` (RFC 8881 sec. 18.35).
pub const OP_EXCHANGE_ID: u32 = 42;
/// `CREATE_SESSION` (RFC 8881 sec. 18.36).
pub const OP_CREATE_SESSION: u32 = 43;
/// `DESTROY_SESSION` (RFC 8881 sec. 18.37).
pub const OP_DESTROY_SESSION: u32 = 44;
/// `FREE_STATEID` (RFC 8881 sec. 18.38).
pub const OP_FREE_STATEID: u32 = 45;
/// `GET_DIR_DELEGATION` (RFC 8881 sec. 18.39).
pub const OP_GET_DIR_DELEGATION: u32 = 46;
/// GETDEVICEINFO (RFC 8881 sec. 18.40).
pub const OP_GETDEVICEINFO: u32 = 47;
/// GETDEVICELIST (RFC 8881 sec. 18.41).
pub const OP_GETDEVICELIST: u32 = 48;
/// LAYOUTCOMMIT (RFC 8881 sec. 18.42).
pub const OP_LAYOUTCOMMIT: u32 = 49;
/// LAYOUTGET (RFC 8881 sec. 18.43).
pub const OP_LAYOUTGET: u32 = 50;
/// LAYOUTRETURN (RFC 8881 sec. 18.44).
pub const OP_LAYOUTRETURN: u32 = 51;
/// `SECINFO_NO_NAME` (RFC 8881 sec. 18.45).
pub const OP_SECINFO_NO_NAME: u32 = 52;
/// SEQUENCE (RFC 8881 sec. 18.46).
pub const OP_SEQUENCE: u32 = 53;
/// `SET_SSV` (RFC 8881 sec. 18.47).
pub const OP_SET_SSV: u32 = 54;
/// `TEST_STATEID` (RFC 8881 sec. 18.48).
pub const OP_TEST_STATEID: u32 = 55;
/// `WANT_DELEGATION` (RFC 8881 sec. 18.49).
pub const OP_WANT_DELEGATION: u32 = 56;
/// `DESTROY_CLIENTID` (RFC 8881 sec. 18.50).
pub const OP_DESTROY_CLIENTID: u32 = 57;
/// `RECLAIM_COMPLETE` (RFC 8881 sec. 18.51).
pub const OP_RECLAIM_COMPLETE: u32 = 58;

/// ALLOCATE (RFC 7862 sec. 15.1).
pub const OP_ALLOCATE: u32 = 59;
/// COPY (RFC 7862 sec. 15.2).
pub const OP_COPY: u32 = 60;
/// `COPY_NOTIFY` (RFC 7862 sec. 15.3).
pub const OP_COPY_NOTIFY: u32 = 61;
/// DEALLOCATE (RFC 7862 sec. 15.4).
pub const OP_DEALLOCATE: u32 = 62;
/// `IO_ADVISE` (RFC 7862 sec. 15.5).
pub const OP_IO_ADVISE: u32 = 63;
/// LAYOUTERROR (RFC 7862 sec. 15.6).
pub const OP_LAYOUTERROR: u32 = 64;
/// LAYOUTSTATS (RFC 7862 sec. 15.7).
pub const OP_LAYOUTSTATS: u32 = 65;
/// `OFFLOAD_CANCEL` (RFC 7862 sec. 15.8).
pub const OP_OFFLOAD_CANCEL: u32 = 66;
/// `OFFLOAD_STATUS` (RFC 7862 sec. 15.9).
pub const OP_OFFLOAD_STATUS: u32 = 67;
/// `READ_PLUS` (RFC 7862 sec. 15.10).
pub const OP_READ_PLUS: u32 = 68;
/// SEEK (RFC 7862 sec. 15.11).
pub const OP_SEEK: u32 = 69;
/// `WRITE_SAME` (RFC 7862 sec. 15.12).
pub const OP_WRITE_SAME: u32 = 70;
/// CLONE (RFC 7862 sec. 15.13).
pub const OP_CLONE: u32 = 71;

/// GETXATTR (RFC 8276 sec. 8.4.1).
pub const OP_GETXATTR: u32 = 72;
/// SETXATTR (RFC 8276 sec. 8.4.2).
pub const OP_SETXATTR: u32 = 73;
/// LISTXATTRS (RFC 8276 sec. 8.4.3).
pub const OP_LISTXATTRS: u32 = 74;
/// REMOVEXATTR (RFC 8276 sec. 8.4.4).
pub const OP_REMOVEXATTR: u32 = 75;

/// `LAYOUT_WCC` (RFC 9766 sec. 3). Operation 76 is unassigned.
pub const OP_LAYOUT_WCC: u32 = 77;

/// ILLEGAL (RFC 7530 sec. 16.38): what a server answers an unknown
/// operation number with.
pub const OP_ILLEGAL: u32 = 10044;

// ---------------------------------------------------------------------------
// ArgOp
// ---------------------------------------------------------------------------

/// One operation of a COMPOUND request (`nfs_argop4`).
///
/// On the wire: the four-byte operation number, then the operation's
/// arguments.
///
/// # Names
///
/// A file name (`component4`) is held as `Vec<u8>` and sent as it is.
/// The type is an `opaque<>` under its typedefs (RFC 7530 sec. 2.1), UTF-8
/// is only the preferred encoding (sec. 12.4), and servers that keep names
/// as uninterpreted bytes are common (sec. 12.3): they store what arrives
/// and compare it octet by octet (sec. 12.8). A name that is not UTF-8 is
/// therefore a name such a server may hold, and the bytes it listed are the
/// only ones that name the file. A server that insists on UTF-8 may answer
/// `NFS4ERR_INVAL` instead (sec. 12.7). From NFSv4.1 the `fs_charset_cap`
/// attribute says which kind a file system is: with
/// [`FSCHARSET_CAP4_CONTAINS_NON_UTF8`](crate::attr::FSCHARSET_CAP4_CONTAINS_NON_UTF8)
/// set, names and link targets pass in both directions unconverted
/// (RFC 8881 sec. 14.4).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ArgOp {
    // --- NFSv4.0 (RFC 7530 sec. 16) ---
    /// ACCESS (op 3): which of the asked-for rights the caller has on the
    /// current filehandle.
    Access {
        /// `ACCESS4_*` bits to check.
        access: u32,
    },
    /// CLOSE (op 4): release an open.
    Close {
        /// The open-owner's next sequence number. Ignored in NFSv4.1.
        seqid: u32,
        /// The open stateid.
        stateid: Stateid4,
    },
    /// COMMIT (op 5): flush unstable writes to stable storage.
    Commit {
        /// First byte to flush.
        offset: u64,
        /// Bytes to flush; 0 means to the end of the file.
        count: u32,
    },
    /// CREATE (op 6): create anything but a regular file.
    Create {
        /// What to create.
        objtype: CreateType4,
        /// Its name in the current directory, as bytes.
        objname: Vec<u8>,
        /// Its initial attributes.
        createattrs: Fattr4,
    },
    /// DELEGPURGE (op 7): discard delegations awaiting reclaim.
    Delegpurge {
        /// The client whose delegations to purge. Ignored in NFSv4.1.
        clientid: u64,
    },
    /// DELEGRETURN (op 8): give a delegation back.
    Delegreturn {
        /// The delegation stateid.
        stateid: Stateid4,
    },
    /// GETATTR (op 9): attributes of the current filehandle.
    Getattr(AttrRequest),
    /// GETFH (op 10): the current filehandle.
    Getfh,
    /// LINK (op 11): hard-link the saved filehandle into the current
    /// directory.
    Link {
        /// Name of the new link, as bytes.
        newname: Vec<u8>,
    },
    /// LOCK (op 12): take a byte-range lock.
    Lock {
        /// Read or write, blocking or not.
        locktype: LockType4,
        /// True when reclaiming a lock held before the server restarted.
        reclaim: bool,
        /// First byte.
        offset: u64,
        /// Length; `u64::MAX` means to the end of the file.
        length: u64,
        /// Who is locking: a new lock-owner or an existing lock stateid.
        locker: Locker4,
    },
    /// LOCKT (op 13): test whether a lock could be taken.
    Lockt {
        /// Read or write.
        locktype: LockType4,
        /// First byte.
        offset: u64,
        /// Length; `u64::MAX` means to the end of the file.
        length: u64,
        /// Who would be locking.
        owner: LockOwner4,
    },
    /// LOCKU (op 14): release a byte-range lock.
    Locku {
        /// Type of the lock being released.
        locktype: LockType4,
        /// The lock-owner's next sequence number. Ignored in NFSv4.1.
        seqid: u32,
        /// The lock stateid.
        lock_stateid: Stateid4,
        /// First byte.
        offset: u64,
        /// Length; `u64::MAX` means to the end of the file.
        length: u64,
    },
    /// LOOKUP (op 15): step into a name in the current directory. The name
    /// is bytes; see [`ArgOp`] on names.
    Lookup(Vec<u8>),
    /// LOOKUPP (op 16): step to the parent directory.
    Lookupp,
    /// NVERIFY (op 17): continue only if the attributes differ.
    Nverify {
        /// Attributes to compare with the object's.
        obj_attributes: Fattr4,
    },
    /// OPEN (op 18): open or create a regular file.
    Open {
        /// The open-owner's next sequence number. Ignored in NFSv4.1.
        seqid: u32,
        /// `OPEN4_SHARE_ACCESS_*` bits, with delegation wants in NFSv4.1.
        share_access: u32,
        /// `OPEN4_SHARE_DENY_*` bits.
        share_deny: u32,
        /// Who is opening.
        owner: OpenOwner4,
        /// Whether and how to create the file.
        openhow: OpenFlag4,
        /// Which file, and by what right.
        claim: OpenClaim4,
    },
    /// OPENATTR (op 19): step into the named-attribute directory.
    Openattr {
        /// Create the directory if the object has none.
        createdir: bool,
    },
    /// `OPEN_CONFIRM` (op 20): confirm an open-owner's first OPEN. Not part
    /// of NFSv4.1.
    OpenConfirm {
        /// The stateid the OPEN returned.
        stateid: Stateid4,
        /// The open-owner's next sequence number.
        seqid: u32,
    },
    /// `OPEN_DOWNGRADE` (op 21): give up some of an open's access.
    OpenDowngrade {
        /// The open stateid.
        stateid: Stateid4,
        /// The open-owner's next sequence number. Ignored in NFSv4.1.
        seqid: u32,
        /// Access to keep.
        share_access: u32,
        /// Deny to keep.
        share_deny: u32,
    },
    /// PUTFH (op 22): make a filehandle current.
    Putfh(Vec<u8>),
    /// PUTPUBFH (op 23): make the public filehandle current.
    Putpubfh,
    /// PUTROOTFH (op 24): make the root filehandle current.
    Putrootfh,
    /// READ (op 25): read from a file.
    Read {
        /// An open, lock or delegation stateid, or a special stateid
        /// (RFC 7530 sec. 9.1.4.3).
        stateid: Stateid4,
        /// First byte.
        offset: u64,
        /// Most bytes to return.
        count: u32,
    },
    /// READDIR (op 26): list a directory.
    Readdir {
        /// Where to resume; 0 to start.
        cookie: u64,
        /// The verifier the previous page returned; zero to start.
        cookieverf: Verifier4,
        /// Most bytes of names and cookies to return.
        dircount: u32,
        /// Most bytes of reply to return.
        maxcount: u32,
        /// Attributes to return for each entry.
        attr_request: AttrRequest,
    },
    /// READLINK (op 27): the target of a symbolic link.
    Readlink,
    /// REMOVE (op 28): remove a name from the current directory.
    Remove {
        /// The name, as bytes.
        target: Vec<u8>,
    },
    /// RENAME (op 29): move a name from the saved directory to the current
    /// one.
    Rename {
        /// Name in the saved directory, as bytes.
        oldname: Vec<u8>,
        /// Name in the current directory, as bytes.
        newname: Vec<u8>,
    },
    /// RENEW (op 30): renew a lease. Not part of NFSv4.1, where any
    /// SEQUENCE renews it.
    Renew {
        /// The client whose lease to renew.
        clientid: u64,
    },
    /// RESTOREFH (op 31): make the saved filehandle current.
    Restorefh,
    /// SAVEFH (op 32): save the current filehandle.
    Savefh,
    /// SECINFO (op 33): the security flavors a name accepts. The name is
    /// bytes; see [`ArgOp`] on names.
    Secinfo(Vec<u8>),
    /// SETATTR (op 34): change attributes.
    Setattr {
        /// A stateid that permits the change; needed when setting the size
        /// of an open file.
        stateid: Stateid4,
        /// The attributes to set.
        obj_attributes: Fattr4,
    },
    /// SETCLIENTID (op 35): introduce the client. Not part of NFSv4.1.
    Setclientid {
        /// Changes when the client restarts.
        client_verifier: Verifier4,
        /// The client's name for itself.
        client_id: Vec<u8>,
        /// RPC program number the server calls back on.
        cb_program: u32,
        /// Network identifier of the callback address, such as `tcp`.
        cb_netid: String,
        /// Universal address the server calls back to.
        cb_addr: String,
        /// Echoed in each callback so the client can tell its clients apart.
        callback_ident: u32,
    },
    /// `SETCLIENTID_CONFIRM` (op 36): confirm the client ID. Not part of
    /// NFSv4.1.
    SetclientidConfirm {
        /// The client ID SETCLIENTID returned.
        clientid: u64,
        /// The verifier SETCLIENTID returned.
        verifier: Verifier4,
    },
    /// VERIFY (op 37): continue only if the attributes match.
    Verify {
        /// Attributes to compare with the object's.
        obj_attributes: Fattr4,
    },
    /// WRITE (op 38): write to a file.
    Write {
        /// An open, lock or delegation stateid, or a special stateid.
        stateid: Stateid4,
        /// First byte.
        offset: u64,
        /// How durably to write before replying.
        stable: StableHow4,
        /// The bytes.
        data: Vec<u8>,
    },
    /// `RELEASE_LOCKOWNER` (op 39): forget a lock-owner. Not part of
    /// NFSv4.1.
    ReleaseLockowner {
        /// The lock-owner.
        lock_owner: LockOwner4,
    },

    // --- NFSv4.1 (RFC 8881 sec. 18) ---
    /// `BACKCHANNEL_CTL` (op 40): change the callback program number and the
    /// credentials the server may use on the backchannel.
    BackchannelCtl {
        /// RPC program number for callbacks.
        cb_program: u32,
        /// Credentials the client will accept.
        sec_parms: Vec<CallbackSecParms4>,
    },
    /// `BIND_CONN_TO_SESSION` (op 41): attach this connection to a session.
    /// Must be the only operation in its COMPOUND.
    BindConnToSession {
        /// The session.
        sessionid: SessionId4,
        /// Which channels the connection should serve.
        dir: ChannelDirFromClient4,
        /// Step the connection up to RDMA.
        use_rdma: bool,
    },
    /// `EXCHANGE_ID` (op 42): introduce the client and learn the server's
    /// identity.
    ExchangeId {
        /// Changes when the client restarts.
        client_verifier: Verifier4,
        /// The client's name for itself.
        client_ownerid: Vec<u8>,
        /// `EXCHGID4_FLAG_*` bits.
        flags: u32,
        /// How the client's state should be protected.
        state_protect: StateProtect4A,
        /// The client implementation's name for itself, if it gives one.
        impl_id: Option<NfsImplId4>,
    },
    /// `CREATE_SESSION` (op 43): create a session for a client ID.
    CreateSession {
        /// The client ID from `EXCHANGE_ID`.
        clientid: u64,
        /// The client ID's own sequence number, from `EXCHANGE_ID`.
        sequence: u32,
        /// `CREATE_SESSION4_FLAG_*` bits.
        flags: u32,
        /// Limits asked for on the fore channel.
        fore_chan: ChannelAttrs4,
        /// Limits offered on the backchannel.
        back_chan: ChannelAttrs4,
        /// RPC program number for callbacks.
        cb_program: u32,
        /// Credentials the client will accept on the backchannel.
        sec_parms: Vec<CallbackSecParms4>,
    },
    /// `DESTROY_SESSION` (op 44): destroy a session.
    DestroySession {
        /// The session.
        sessionid: SessionId4,
    },
    /// `FREE_STATEID` (op 45): tell the server a stateid is no longer in
    /// use.
    FreeStateid {
        /// The stateid.
        stateid: Stateid4,
    },
    /// `GET_DIR_DELEGATION` (op 46): ask for a delegation on the current
    /// directory.
    GetDirDelegation {
        /// Call back when a delegation becomes available.
        signal_deleg_avail: bool,
        /// Notifications wanted (`NOTIFY4_*` bits).
        notification_types: Vec<u32>,
        /// How long the server may hold back child attribute changes.
        child_attr_delay: NfsTime4,
        /// How long the server may hold back directory attribute changes.
        dir_attr_delay: NfsTime4,
        /// Child attributes to be told about.
        child_attributes: Vec<u32>,
        /// Directory attributes to be told about.
        dir_attributes: Vec<u32>,
    },
    /// GETDEVICEINFO (op 47): how to reach a pNFS device.
    Getdeviceinfo {
        /// The device.
        deviceid: DeviceId4,
        /// The layout type the address is wanted for.
        layout_type: LayoutType4,
        /// Most bytes of reply to return; 0 to register for notifications
        /// without fetching the address.
        maxcount: u32,
        /// Device notifications wanted (`NOTIFY_DEVICEID4_*` bits).
        notify_types: Vec<u32>,
    },
    /// GETDEVICELIST (op 48): the pNFS devices of a file system. Optional in
    /// NFSv4.1 (RFC 8881 sec. 18.41), Mandatory-Not-to-Implement in NFSv4.2
    /// (RFC 7862 sec. 14.2); kept for NFSv4.1 servers and probing.
    Getdevicelist {
        /// The layout type.
        layout_type: LayoutType4,
        /// Most device IDs to return.
        maxdevices: u32,
        /// Where to resume; 0 to start.
        cookie: u64,
        /// The verifier the previous page returned; zero to start.
        cookieverf: Verifier4,
    },
    /// LAYOUTCOMMIT (op 49): tell the metadata server about data written
    /// through a layout.
    Layoutcommit {
        /// First byte written.
        offset: u64,
        /// Bytes covered.
        length: u64,
        /// True when reclaiming after a server restart.
        reclaim: bool,
        /// The layout stateid.
        stateid: Stateid4,
        /// Offset of the last byte written, if the file may have grown.
        last_write_offset: Option<u64>,
        /// The modification time to record, if the client supplies one.
        time_modify: Option<NfsTime4>,
        /// Layout-type-specific details.
        layoutupdate: LayoutUpdate4,
    },
    /// LAYOUTGET (op 50): get a layout for a byte range.
    Layoutget {
        /// Call back when a layout becomes available.
        signal_layout_avail: bool,
        /// The layout type wanted.
        layout_type: LayoutType4,
        /// Read, or read and write.
        iomode: LayoutIoMode4,
        /// First byte wanted.
        offset: u64,
        /// Bytes wanted; `u64::MAX` means to the end of the file.
        length: u64,
        /// Fewest bytes worth returning.
        minlength: u64,
        /// An open, lock or delegation stateid the first time; the layout
        /// stateid after that.
        stateid: Stateid4,
        /// Most bytes of layout to return.
        maxcount: u32,
    },
    /// LAYOUTRETURN (op 51): give a layout back.
    Layoutreturn {
        /// True when returning layouts held before a server restart.
        reclaim: bool,
        /// The layout type.
        layout_type: LayoutType4,
        /// Which I/O mode to return; `Any` for both.
        iomode: LayoutIoMode4,
        /// What is being returned.
        layoutreturn: LayoutReturn4,
    },
    /// `SECINFO_NO_NAME` (op 52): the security flavors of the current
    /// filehandle or its parent.
    SecinfoNoName {
        /// `SECINFO_STYLE4_CURRENT_FH` (0) or `SECINFO_STYLE4_PARENT` (1).
        style: u32,
    },
    /// SEQUENCE (op 53): name the session and slot a COMPOUND runs in. Must
    /// come first.
    Sequence {
        /// The session.
        sessionid: SessionId4,
        /// The slot's sequence number for this request.
        sequenceid: u32,
        /// The slot.
        slotid: u32,
        /// The highest slot the client has a request outstanding on.
        highest_slotid: u32,
        /// Ask the server to keep the reply for replay.
        cachethis: bool,
    },
    /// `SET_SSV` (op 54): change the secret state verifier.
    SetSsv {
        /// The new value, which the server combines with the current one by
        /// exclusive-or.
        ssv: Vec<u8>,
        /// HMAC of the SEQUENCE arguments under the current SSV.
        digest: Vec<u8>,
    },
    /// `TEST_STATEID` (op 55): ask which stateids are still valid.
    TestStateid {
        /// The stateids.
        stateids: Vec<Stateid4>,
    },
    /// `WANT_DELEGATION` (op 56): ask for a delegation without opening.
    WantDelegation {
        /// `OPEN4_SHARE_ACCESS_WANT_*` bits.
        want: u32,
        /// By what right.
        claim: DelegClaim4,
    },
    /// `DESTROY_CLIENTID` (op 57): destroy a client ID that has no sessions.
    DestroyClientid {
        /// The client ID.
        clientid: u64,
    },
    /// `RECLAIM_COMPLETE` (op 58): the client has finished reclaiming.
    ReclaimComplete {
        /// True when only the current filehandle's file system is done.
        one_fs: bool,
    },

    // --- NFSv4.2 (RFC 7862 sec. 15) ---
    /// ALLOCATE (op 59): reserve space for a byte range.
    Allocate {
        /// A stateid open for writing.
        stateid: Stateid4,
        /// First byte.
        offset: u64,
        /// Bytes to reserve.
        length: u64,
    },
    /// COPY (op 60): copy from the saved filehandle to the current one, on
    /// the server.
    Copy {
        /// A stateid for the source: an open stateid for a copy within one
        /// server, the `COPY_NOTIFY` stateid for a copy between two.
        src_stateid: Stateid4,
        /// A stateid open for writing on the destination.
        dst_stateid: Stateid4,
        /// First byte to copy.
        src_offset: u64,
        /// Where to put it.
        dst_offset: u64,
        /// Bytes to copy; 0 means to the end of the source.
        count: u64,
        /// The client needs the bytes copied in order.
        consecutive: bool,
        /// The client needs the copy done before the reply.
        synchronous: bool,
        /// Where the source is, for a copy between two servers; empty for a
        /// copy within one.
        source_server: Vec<Netloc4>,
    },
    /// `COPY_NOTIFY` (op 61): tell the source server a copy is coming from
    /// another server.
    CopyNotify {
        /// A stateid open for reading on the source.
        src_stateid: Stateid4,
        /// The server that will do the copying.
        destination_server: Netloc4,
    },
    /// DEALLOCATE (op 62): punch a hole.
    Deallocate {
        /// A stateid open for writing.
        stateid: Stateid4,
        /// First byte.
        offset: u64,
        /// Bytes to release.
        length: u64,
    },
    /// `IO_ADVISE` (op 63): describe how a byte range will be used.
    IoAdvise {
        /// An open stateid.
        stateid: Stateid4,
        /// First byte.
        offset: u64,
        /// Bytes covered; 0 means to the end of the file.
        count: u64,
        /// `IO_ADVISE4_*` bit numbers set.
        hints: Vec<u32>,
    },
    /// LAYOUTERROR (op 64): report errors from data servers.
    Layouterror {
        /// First byte affected.
        offset: u64,
        /// Bytes affected.
        length: u64,
        /// The layout stateid.
        stateid: Stateid4,
        /// The errors.
        errors: Vec<DeviceError4>,
    },
    /// LAYOUTSTATS (op 65): report I/O statistics for a layout.
    Layoutstats {
        /// First byte covered.
        offset: u64,
        /// Bytes covered.
        length: u64,
        /// The layout stateid.
        stateid: Stateid4,
        /// Reads done.
        read: IoInfo4,
        /// Writes done.
        write: IoInfo4,
        /// The device the statistics are for.
        deviceid: DeviceId4,
        /// Layout-type-specific details.
        layoutupdate: LayoutUpdate4,
    },
    /// `OFFLOAD_CANCEL` (op 66): cancel a copy running in the background.
    OffloadCancel {
        /// The copy's stateid.
        stateid: Stateid4,
    },
    /// `OFFLOAD_STATUS` (op 67): how far a background copy has got.
    OffloadStatus {
        /// The copy's stateid.
        stateid: Stateid4,
    },
    /// `READ_PLUS` (op 68): read, with holes reported as holes.
    ReadPlus {
        /// An open, lock or delegation stateid, or a special stateid.
        stateid: Stateid4,
        /// First byte.
        offset: u64,
        /// Most bytes to return.
        count: u32,
    },
    /// SEEK (op 69): find the next data or the next hole.
    Seek {
        /// An open stateid.
        stateid: Stateid4,
        /// Where to start looking.
        offset: u64,
        /// What to look for.
        what: DataContent4,
    },
    /// `WRITE_SAME` (op 70): write one pattern over many blocks.
    WriteSame {
        /// A stateid open for writing.
        stateid: Stateid4,
        /// How durably to write before replying.
        stable: StableHow4,
        /// The pattern and where it goes.
        adb: AppDataBlock4,
    },
    /// CLONE (op 71): share blocks from the saved filehandle into the
    /// current one.
    Clone {
        /// A stateid open for reading on the source.
        src_stateid: Stateid4,
        /// A stateid open for writing on the destination.
        dst_stateid: Stateid4,
        /// First byte to clone.
        src_offset: u64,
        /// Where to put it.
        dst_offset: u64,
        /// Bytes to clone; 0 means to the end of the source.
        count: u64,
    },

    // --- Extended attributes (RFC 8276 sec. 8.4) ---
    /// GETXATTR (op 72): the value of an extended attribute.
    Getxattr {
        /// The attribute's name, without a namespace prefix. Bytes, like a
        /// file name: `xattrkey4` is a `component4`, handled as file names
        /// are and never interpreted (RFC 8276 sec. 8.1).
        name: Vec<u8>,
    },
    /// SETXATTR (op 73): set an extended attribute.
    Setxattr {
        /// Whether the attribute may be created or replaced.
        option: SetxattrOption4,
        /// The attribute's name, as bytes.
        key: Vec<u8>,
        /// Its value.
        value: Vec<u8>,
    },
    /// LISTXATTRS (op 74): the names of a file's extended attributes.
    Listxattrs {
        /// Where to resume; 0 to start.
        cookie: u64,
        /// Most bytes of reply to return.
        maxcount: u32,
    },
    /// REMOVEXATTR (op 75): remove an extended attribute.
    Removexattr {
        /// The attribute's name, as bytes.
        name: Vec<u8>,
    },

    // --- Weak cache consistency for layouts (RFC 9766 sec. 3) ---
    /// `LAYOUT_WCC` (op 77): give the metadata server the attributes the
    /// client saw on the data servers after writing through a layout, so the
    /// server need not ask them itself.
    LayoutWcc {
        /// The layout stateid.
        stateid: Stateid4,
        /// The layout type, which decides how `body` is encoded.
        layout_type: LayoutType4,
        /// The type-specific attributes; for flexible files, an encoded
        /// [`FfLayoutWcc4`](crate::pnfs::flexfiles::FfLayoutWcc4).
        body: Vec<u8>,
    },

    /// ILLEGAL (op 10044): an operation number no server implements, which
    /// it answers with `NFS4ERR_OP_ILLEGAL`.
    Illegal,
}

impl ArgOp {
    /// The operation number.
    #[must_use]
    pub const fn opcode(&self) -> u32 {
        match self {
            Self::Access { .. } => OP_ACCESS,
            Self::Close { .. } => OP_CLOSE,
            Self::Commit { .. } => OP_COMMIT,
            Self::Create { .. } => OP_CREATE,
            Self::Delegpurge { .. } => OP_DELEGPURGE,
            Self::Delegreturn { .. } => OP_DELEGRETURN,
            Self::Getattr(_) => OP_GETATTR,
            Self::Getfh => OP_GETFH,
            Self::Link { .. } => OP_LINK,
            Self::Lock { .. } => OP_LOCK,
            Self::Lockt { .. } => OP_LOCKT,
            Self::Locku { .. } => OP_LOCKU,
            Self::Lookup(_) => OP_LOOKUP,
            Self::Lookupp => OP_LOOKUPP,
            Self::Nverify { .. } => OP_NVERIFY,
            Self::Open { .. } => OP_OPEN,
            Self::Openattr { .. } => OP_OPENATTR,
            Self::OpenConfirm { .. } => OP_OPEN_CONFIRM,
            Self::OpenDowngrade { .. } => OP_OPEN_DOWNGRADE,
            Self::Putfh(_) => OP_PUTFH,
            Self::Putpubfh => OP_PUTPUBFH,
            Self::Putrootfh => OP_PUTROOTFH,
            Self::Read { .. } => OP_READ,
            Self::Readdir { .. } => OP_READDIR,
            Self::Readlink => OP_READLINK,
            Self::Remove { .. } => OP_REMOVE,
            Self::Rename { .. } => OP_RENAME,
            Self::Renew { .. } => OP_RENEW,
            Self::Restorefh => OP_RESTOREFH,
            Self::Savefh => OP_SAVEFH,
            Self::Secinfo(_) => OP_SECINFO,
            Self::Setattr { .. } => OP_SETATTR,
            Self::Setclientid { .. } => OP_SETCLIENTID,
            Self::SetclientidConfirm { .. } => OP_SETCLIENTID_CONFIRM,
            Self::Verify { .. } => OP_VERIFY,
            Self::Write { .. } => OP_WRITE,
            Self::ReleaseLockowner { .. } => OP_RELEASE_LOCKOWNER,
            Self::BackchannelCtl { .. } => OP_BACKCHANNEL_CTL,
            Self::BindConnToSession { .. } => OP_BIND_CONN_TO_SESSION,
            Self::ExchangeId { .. } => OP_EXCHANGE_ID,
            Self::CreateSession { .. } => OP_CREATE_SESSION,
            Self::DestroySession { .. } => OP_DESTROY_SESSION,
            Self::FreeStateid { .. } => OP_FREE_STATEID,
            Self::GetDirDelegation { .. } => OP_GET_DIR_DELEGATION,
            Self::Getdeviceinfo { .. } => OP_GETDEVICEINFO,
            Self::Getdevicelist { .. } => OP_GETDEVICELIST,
            Self::Layoutcommit { .. } => OP_LAYOUTCOMMIT,
            Self::Layoutget { .. } => OP_LAYOUTGET,
            Self::Layoutreturn { .. } => OP_LAYOUTRETURN,
            Self::SecinfoNoName { .. } => OP_SECINFO_NO_NAME,
            Self::Sequence { .. } => OP_SEQUENCE,
            Self::SetSsv { .. } => OP_SET_SSV,
            Self::TestStateid { .. } => OP_TEST_STATEID,
            Self::WantDelegation { .. } => OP_WANT_DELEGATION,
            Self::DestroyClientid { .. } => OP_DESTROY_CLIENTID,
            Self::ReclaimComplete { .. } => OP_RECLAIM_COMPLETE,
            Self::Allocate { .. } => OP_ALLOCATE,
            Self::Copy { .. } => OP_COPY,
            Self::CopyNotify { .. } => OP_COPY_NOTIFY,
            Self::Deallocate { .. } => OP_DEALLOCATE,
            Self::IoAdvise { .. } => OP_IO_ADVISE,
            Self::Layouterror { .. } => OP_LAYOUTERROR,
            Self::Layoutstats { .. } => OP_LAYOUTSTATS,
            Self::OffloadCancel { .. } => OP_OFFLOAD_CANCEL,
            Self::OffloadStatus { .. } => OP_OFFLOAD_STATUS,
            Self::ReadPlus { .. } => OP_READ_PLUS,
            Self::Seek { .. } => OP_SEEK,
            Self::WriteSame { .. } => OP_WRITE_SAME,
            Self::Clone { .. } => OP_CLONE,
            Self::Getxattr { .. } => OP_GETXATTR,
            Self::Setxattr { .. } => OP_SETXATTR,
            Self::Listxattrs { .. } => OP_LISTXATTRS,
            Self::Removexattr { .. } => OP_REMOVEXATTR,
            Self::LayoutWcc { .. } => OP_LAYOUT_WCC,
            Self::Illegal => OP_ILLEGAL,
        }
    }

    /// The first minor version that defines the operation and its arguments:
    /// 0, 1 or 2.
    #[must_use]
    pub fn min_minor_version(&self) -> u32 {
        use crate::wire::{CreateHow4, OPEN4_SHARE_ACCESS_BOTH, OpenDelegationType4};
        use crate::wire_v41::{EXCHGID4_FLAG_SUPP_FENCE_OPS, OPEN4_SHARE_ACCESS_WANT_DELEG_TIMESTAMPS, OPEN4_SHARE_ACCESS_WANT_OPEN_XOR_DELEGATION};
        use crate::wire_v42::{ACCESS4_XALIST, ACCESS4_XAREAD, ACCESS4_XAWRITE};

        const V42_WANT_BITS: u32 = OPEN4_SHARE_ACCESS_WANT_DELEG_TIMESTAMPS | OPEN4_SHARE_ACCESS_WANT_OPEN_XOR_DELEGATION;

        let attrs_min = |req: &AttrRequest| -> u32 {
            req.numbers().fold(0u32, |acc, n| {
                let v = if n >= 77 { 2 } else { u32::from(n >= 56) };
                acc.max(v)
            })
        };

        let op_min = min_minor_version(self.opcode());
        let arg_min = match self {
            Self::Access { access } if access & (ACCESS4_XAREAD | ACCESS4_XAWRITE | ACCESS4_XALIST) != 0 => 2,
            Self::ExchangeId { flags, .. } if flags & EXCHGID4_FLAG_SUPP_FENCE_OPS != 0 => 2,
            Self::Layoutreturn { layoutreturn: LayoutReturn4::File(f), .. } if f.stateid.is_anonymous() => 2,
            Self::WantDelegation { want, claim } => {
                if want & V42_WANT_BITS != 0 || matches!(claim, DelegClaim4::Previous(OpenDelegationType4::ReadAttrsDeleg | OpenDelegationType4::WriteAttrsDeleg)) {
                    2
                } else {
                    1
                }
            },
            Self::Open { share_access, openhow, claim, .. } => {
                let mut v = 0u32;
                if share_access & V42_WANT_BITS != 0 {
                    v = 2;
                } else if share_access & !OPEN4_SHARE_ACCESS_BOTH != 0 {
                    v = v.max(1);
                }
                match claim {
                    OpenClaim4::Previous(OpenDelegationType4::ReadAttrsDeleg | OpenDelegationType4::WriteAttrsDeleg) => v = 2,
                    OpenClaim4::Fh | OpenClaim4::DelegCurFh(_) | OpenClaim4::DelegPrevFh | OpenClaim4::Previous(OpenDelegationType4::NoneExt) => v = v.max(1),
                    _ => {},
                }
                match openhow {
                    OpenFlag4::Create(CreateHow4::Exclusive41 { attrs, .. }) => v = v.max(1).max(attrs_min(&attrs.bitmap)),
                    OpenFlag4::Create(CreateHow4::Unchecked(attrs) | CreateHow4::Guarded(attrs)) => v = v.max(attrs_min(&attrs.bitmap)),
                    OpenFlag4::NoCreate | OpenFlag4::Create(CreateHow4::Exclusive(_)) => {},
                }
                v
            },
            Self::Getattr(req) | Self::Readdir { attr_request: req, .. } => attrs_min(req),
            Self::Setattr { obj_attributes, .. } | Self::Create { createattrs: obj_attributes, .. } | Self::Verify { obj_attributes } | Self::Nverify { obj_attributes } => attrs_min(&obj_attributes.bitmap),
            _ => 0,
        };
        op_min.max(arg_min)
    }

    /// Whether NFSv4.1 removed the operation (RFC 8881 sec. 18): the
    /// client-ID and sequence-number operations that sessions replaced.
    #[must_use]
    pub const fn removed_in_v41(&self) -> bool {
        matches!(self, Self::OpenConfirm { .. } | Self::Renew { .. } | Self::Setclientid { .. } | Self::SetclientidConfirm { .. } | Self::ReleaseLockowner { .. })
    }

    /// Whether NFSv4.2 forbids the operation (`MNI`, RFC 7862 sec. 13-14):
    /// everything removed in NFSv4.1 plus `GETDEVICELIST` (RFC 7862 sec. 14.2).
    #[must_use]
    pub const fn removed_in_v42(&self) -> bool {
        self.removed_in_v41() || matches!(self, Self::Getdevicelist { .. })
    }

    /// Whether running the operation twice differs from running it once.
    ///
    /// These are the operations whose reply a session's reply cache must
    /// keep (RFC 8881 sec. 2.10.6.1.3): replayed without the cached reply,
    /// a second CREATE fails where the first succeeded, a second OPEN takes
    /// a second share, a second LAYOUTGET advances the layout stateid, and a
    /// second `WRITE_SAME` starts a second background offload. Reads,
    /// lookups, and plain writes of the same bytes to the same place are
    /// safe to run again.
    #[must_use]
    pub const fn is_non_idempotent(&self) -> bool {
        matches!(
            self,
            Self::Close { .. }
                | Self::Create { .. }
                | Self::Delegpurge { .. }
                | Self::Delegreturn { .. }
                | Self::Link { .. }
                | Self::Lock { .. }
                | Self::Locku { .. }
                | Self::Open { .. }
                | Self::Openattr { createdir: true }
                | Self::OpenConfirm { .. }
                | Self::OpenDowngrade { .. }
                | Self::Remove { .. }
                | Self::Rename { .. }
                | Self::Setattr { .. }
                | Self::BackchannelCtl { .. }
                | Self::ExchangeId { .. }
                | Self::CreateSession { .. }
                | Self::DestroySession { .. }
                | Self::DestroyClientid { .. }
                | Self::FreeStateid { .. }
                | Self::GetDirDelegation { .. }
                | Self::Layoutcommit { .. }
                | Self::Layoutget { .. }
                | Self::Layoutreturn { .. }
                | Self::SetSsv { .. }
                | Self::WantDelegation { .. }
                | Self::ReclaimComplete { .. }
                | Self::Allocate { .. }
                | Self::Copy { .. }
                | Self::CopyNotify { .. }
                | Self::Deallocate { .. }
                | Self::OffloadCancel { .. }
                | Self::WriteSame { .. }
                | Self::Clone { .. }
                | Self::Setxattr { .. }
                | Self::Removexattr { .. }
        )
    }
}

/// The first minor version that defines operation number `opcode`.
#[must_use]
pub const fn min_minor_version(opcode: u32) -> u32 {
    match opcode {
        OP_BACKCHANNEL_CTL..=OP_RECLAIM_COMPLETE => 1,
        OP_ALLOCATE..=OP_REMOVEXATTR | OP_LAYOUT_WCC => 2,
        _ => 0,
    }
}

impl Pack for ArgOp {
    counted_size!();

    fn pack(&self, out: &mut impl Write) -> onc_xdr::Result<usize> {
        let mut e = Enc::new(out);
        e.u32(self.opcode());
        match self {
            Self::Getfh | Self::Lookupp | Self::Putpubfh | Self::Putrootfh | Self::Readlink | Self::Restorefh | Self::Savefh | Self::Illegal => {},

            // --- NFSv4.0 ---
            Self::Access { access } => {
                e.u32(*access);
            },
            Self::Close { seqid, stateid } => {
                e.u32(*seqid);
                e.stateid(stateid);
            },
            Self::Commit { offset, count } => {
                e.u64(*offset);
                e.u32(*count);
            },
            Self::Create { objtype, objname, createattrs } => {
                e.put(objtype);
                e.opaque(objname);
                e.put(createattrs);
            },
            Self::Delegpurge { clientid } | Self::Renew { clientid } | Self::DestroyClientid { clientid } => {
                e.u64(*clientid);
            },
            Self::Delegreturn { stateid } | Self::FreeStateid { stateid } | Self::OffloadCancel { stateid } | Self::OffloadStatus { stateid } => {
                e.stateid(stateid);
            },
            Self::Getattr(attr_request) => {
                e.put(attr_request);
            },
            // component4 (and xattrkey4, which is one): the bytes as given.
            Self::Link { newname: name } | Self::Lookup(name) | Self::Remove { target: name } | Self::Secinfo(name) | Self::Getxattr { name } | Self::Removexattr { name } => {
                e.opaque(name);
            },
            Self::Lock { locktype, reclaim, offset, length, locker } => {
                e.u32(locktype.as_u32());
                e.bool(*reclaim);
                e.u64(*offset);
                e.u64(*length);
                e.put(locker);
            },
            Self::Lockt { locktype, offset, length, owner } => {
                e.u32(locktype.as_u32());
                e.u64(*offset);
                e.u64(*length);
                e.put(owner);
            },
            Self::Locku { locktype, seqid, lock_stateid, offset, length } => {
                e.u32(locktype.as_u32());
                e.u32(*seqid);
                e.stateid(lock_stateid);
                e.u64(*offset);
                e.u64(*length);
            },
            Self::Nverify { obj_attributes } | Self::Verify { obj_attributes } => {
                e.put(obj_attributes);
            },
            Self::Open { seqid, share_access, share_deny, owner, openhow, claim } => {
                e.u32(*seqid);
                e.u32(*share_access);
                e.u32(*share_deny);
                e.put(owner);
                e.enc(openhow);
                e.enc(claim);
            },
            Self::Openattr { createdir } => {
                e.bool(*createdir);
            },
            Self::OpenConfirm { stateid, seqid } => {
                e.stateid(stateid);
                e.u32(*seqid);
            },
            Self::OpenDowngrade { stateid, seqid, share_access, share_deny } => {
                e.stateid(stateid);
                e.u32(*seqid);
                e.u32(*share_access);
                e.u32(*share_deny);
            },
            Self::Putfh(fh) => {
                e.opaque(fh);
            },
            Self::Read { stateid, offset, count } | Self::ReadPlus { stateid, offset, count } => {
                e.stateid(stateid);
                e.u64(*offset);
                e.u32(*count);
            },
            Self::Readdir { cookie, cookieverf, dircount, maxcount, attr_request } => {
                e.u64(*cookie);
                e.fixed(cookieverf);
                e.u32(*dircount);
                e.u32(*maxcount);
                e.put(attr_request);
            },
            Self::Rename { oldname, newname } => {
                e.opaque(oldname);
                e.opaque(newname);
            },
            Self::Setattr { stateid, obj_attributes } => {
                e.stateid(stateid);
                e.put(obj_attributes);
            },
            Self::Setclientid { client_verifier, client_id, cb_program, cb_netid, cb_addr, callback_ident } => {
                e.fixed(client_verifier);
                e.opaque(client_id);
                e.u32(*cb_program);
                e.string(cb_netid);
                e.string(cb_addr);
                e.u32(*callback_ident);
            },
            Self::SetclientidConfirm { clientid, verifier } => {
                e.u64(*clientid);
                e.fixed(verifier);
            },
            Self::Write { stateid, offset, stable, data } => {
                e.stateid(stateid);
                e.u64(*offset);
                e.u32(stable.as_u32());
                e.opaque(data);
            },
            Self::ReleaseLockowner { lock_owner } => {
                e.put(lock_owner);
            },

            // --- NFSv4.1 ---
            Self::BackchannelCtl { cb_program, sec_parms } => {
                e.u32(*cb_program);
                e.enc_list(sec_parms);
            },
            Self::BindConnToSession { sessionid, dir, use_rdma } => {
                e.fixed(sessionid);
                e.u32(dir.as_u32());
                e.bool(*use_rdma);
            },
            Self::ExchangeId { client_verifier, client_ownerid, flags, state_protect, impl_id } => {
                e.fixed(client_verifier);
                e.opaque(client_ownerid);
                e.u32(*flags);
                e.enc(state_protect);
                // eia_client_impl_id<1>: a counted array of at most one.
                e.at_most_one(impl_id.as_ref(), Enc::enc);
            },
            Self::CreateSession { clientid, sequence, flags, fore_chan, back_chan, cb_program, sec_parms } => {
                e.u64(*clientid);
                e.u32(*sequence);
                e.u32(*flags);
                e.enc(fore_chan);
                e.enc(back_chan);
                e.u32(*cb_program);
                e.enc_list(sec_parms);
            },
            Self::DestroySession { sessionid } => {
                e.fixed(sessionid);
            },
            Self::GetDirDelegation { signal_deleg_avail, notification_types, child_attr_delay, dir_attr_delay, child_attributes, dir_attributes } => {
                e.bool(*signal_deleg_avail);
                e.bitmap(notification_types);
                e.enc(child_attr_delay);
                e.enc(dir_attr_delay);
                e.bitmap(child_attributes);
                e.bitmap(dir_attributes);
            },
            Self::Getdeviceinfo { deviceid, layout_type, maxcount, notify_types } => {
                e.fixed(deviceid);
                e.u32(layout_type.as_u32());
                e.u32(*maxcount);
                e.bitmap(notify_types);
            },
            Self::Getdevicelist { layout_type, maxdevices, cookie, cookieverf } => {
                e.u32(layout_type.as_u32());
                e.u32(*maxdevices);
                e.u64(*cookie);
                e.fixed(cookieverf);
            },
            Self::Layoutcommit { offset, length, reclaim, stateid, last_write_offset, time_modify, layoutupdate } => {
                e.u64(*offset);
                e.u64(*length);
                e.bool(*reclaim);
                e.stateid(stateid);
                // newoffset4 and newtime4 are unions on a bool, which is the
                // same wire form as optional data.
                e.option(last_write_offset.as_ref(), |e, off| {
                    e.u64(*off);
                });
                e.option(time_modify.as_ref(), |e, t| {
                    e.enc(t);
                });
                e.enc(layoutupdate);
            },
            Self::Layoutget { signal_layout_avail, layout_type, iomode, offset, length, minlength, stateid, maxcount } => {
                e.bool(*signal_layout_avail);
                e.u32(layout_type.as_u32());
                e.u32(iomode.as_u32());
                e.u64(*offset);
                e.u64(*length);
                e.u64(*minlength);
                e.stateid(stateid);
                e.u32(*maxcount);
            },
            Self::Layoutreturn { reclaim, layout_type, iomode, layoutreturn } => {
                e.bool(*reclaim);
                e.u32(layout_type.as_u32());
                e.u32(iomode.as_u32());
                e.enc(layoutreturn);
            },
            Self::SecinfoNoName { style } => {
                e.u32(*style);
            },
            Self::Sequence { sessionid, sequenceid, slotid, highest_slotid, cachethis } => {
                e.fixed(sessionid);
                e.u32(*sequenceid);
                e.u32(*slotid);
                e.u32(*highest_slotid);
                e.bool(*cachethis);
            },
            Self::SetSsv { ssv, digest } => {
                e.opaque(ssv);
                e.opaque(digest);
            },
            Self::TestStateid { stateids } => {
                e.list(stateids, |e, sid| {
                    e.stateid(sid);
                });
            },
            Self::WantDelegation { want, claim } => {
                e.u32(*want);
                e.enc(claim);
            },
            Self::ReclaimComplete { one_fs } => {
                e.bool(*one_fs);
            },

            // --- NFSv4.2 ---
            Self::Allocate { stateid, offset, length } | Self::Deallocate { stateid, offset, length } => {
                e.stateid(stateid);
                e.u64(*offset);
                e.u64(*length);
            },
            Self::Copy { src_stateid, dst_stateid, src_offset, dst_offset, count, consecutive, synchronous, source_server } => {
                e.stateid(src_stateid);
                e.stateid(dst_stateid);
                e.u64(*src_offset);
                e.u64(*dst_offset);
                e.u64(*count);
                e.bool(*consecutive);
                e.bool(*synchronous);
                e.enc_list(source_server);
            },
            Self::CopyNotify { src_stateid, destination_server } => {
                e.stateid(src_stateid);
                e.enc(destination_server);
            },
            Self::IoAdvise { stateid, offset, count, hints } => {
                e.stateid(stateid);
                e.u64(*offset);
                e.u64(*count);
                e.bitmap(hints);
            },
            Self::Layouterror { offset, length, stateid, errors } => {
                e.u64(*offset);
                e.u64(*length);
                e.stateid(stateid);
                e.enc_list(errors);
            },
            Self::Layoutstats { offset, length, stateid, read, write, deviceid, layoutupdate } => {
                e.u64(*offset);
                e.u64(*length);
                e.stateid(stateid);
                e.enc(read);
                e.enc(write);
                e.fixed(deviceid);
                e.enc(layoutupdate);
            },
            Self::Seek { stateid, offset, what } => {
                e.stateid(stateid);
                e.u64(*offset);
                e.u32(what.as_u32());
            },
            Self::WriteSame { stateid, stable, adb } => {
                e.stateid(stateid);
                e.u32(stable.as_u32());
                e.enc(adb);
            },
            Self::Clone { src_stateid, dst_stateid, src_offset, dst_offset, count } => {
                e.stateid(src_stateid);
                e.stateid(dst_stateid);
                e.u64(*src_offset);
                e.u64(*dst_offset);
                e.u64(*count);
            },

            // --- Extended attributes ---
            Self::Setxattr { option, key, value } => {
                e.u32(option.as_u32());
                e.opaque(key);
                e.opaque(value);
            },
            Self::Listxattrs { cookie, maxcount } => {
                e.u64(*cookie);
                e.u32(*maxcount);
            },

            // --- LAYOUT_WCC ---
            Self::LayoutWcc { stateid, layout_type, body } => {
                e.stateid(stateid);
                e.u32(layout_type.as_u32());
                e.opaque(body);
            },
        }
        e.finish()
    }
}

// ---------------------------------------------------------------------------
// COMPOUND
// ---------------------------------------------------------------------------

/// A COMPOUND request (`COMPOUND4args`, RFC 7530 sec. 15.2).
///
/// The server runs the operations in order against a current filehandle
/// they change as they go, and stops at the first that fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompoundArgs {
    /// A label the server echoes in the reply; any UTF-8, usually empty.
    pub tag: String,
    /// The minor version: 0, 1 or 2.
    pub minorversion: u32,
    /// The operations.
    pub ops: Vec<ArgOp>,
}

impl Pack for CompoundArgs {
    counted_size!();

    fn pack(&self, out: &mut impl Write) -> onc_xdr::Result<usize> {
        let mut e = Enc::new(out);
        e.string(&self.tag);
        e.u32(self.minorversion);
        e.list(&self.ops, |e, op| {
            e.put(op);
        });
        e.finish()
    }
}

/// A chain of operations for one COMPOUND.
///
/// ```
/// use nfs_v4::{AttrRequest, CompoundBuilder};
///
/// let ops = CompoundBuilder::new().putrootfh().lookup("etc").getfh().getattr(AttrRequest::shell_attrs()).build();
/// assert_eq!(ops.len(), 4);
/// ```
#[derive(Debug, Clone, Default)]
pub struct CompoundBuilder {
    ops: Vec<ArgOp>,
}

impl CompoundBuilder {
    /// An empty chain.
    #[must_use]
    pub const fn new() -> Self {
        Self { ops: Vec::new() }
    }

    /// The operations, in the order they were added.
    #[must_use]
    pub fn build(self) -> Vec<ArgOp> {
        self.ops
    }

    /// Add any operation.
    #[must_use]
    pub fn op(mut self, op: ArgOp) -> Self {
        self.ops.push(op);
        self
    }

    /// PUTROOTFH: start at the root of the server's namespace.
    #[must_use]
    pub fn putrootfh(self) -> Self {
        self.op(ArgOp::Putrootfh)
    }

    /// PUTPUBFH: start at the public filehandle.
    #[must_use]
    pub fn putpubfh(self) -> Self {
        self.op(ArgOp::Putpubfh)
    }

    /// PUTFH: start at a known filehandle.
    #[must_use]
    pub fn putfh(self, fh: Vec<u8>) -> Self {
        self.op(ArgOp::Putfh(fh))
    }

    /// LOOKUP: step into a name. The name is sent as the bytes given, so
    /// a `&str` and the `raw_name` of a directory entry both work.
    #[must_use]
    pub fn lookup(self, name: &(impl AsRef<[u8]> + ?Sized)) -> Self {
        self.op(ArgOp::Lookup(name.as_ref().to_vec()))
    }

    /// LOOKUPP: step to the parent.
    #[must_use]
    pub fn lookupp(self) -> Self {
        self.op(ArgOp::Lookupp)
    }

    /// GETFH: return the current filehandle.
    #[must_use]
    pub fn getfh(self) -> Self {
        self.op(ArgOp::Getfh)
    }

    /// SAVEFH: save the current filehandle.
    #[must_use]
    pub fn savefh(self) -> Self {
        self.op(ArgOp::Savefh)
    }

    /// RESTOREFH: make the saved filehandle current.
    #[must_use]
    pub fn restorefh(self) -> Self {
        self.op(ArgOp::Restorefh)
    }

    /// GETATTR: return attributes of the current filehandle.
    #[must_use]
    pub fn getattr(self, attrs: AttrRequest) -> Self {
        self.op(ArgOp::Getattr(attrs))
    }

    /// SETATTR: change attributes.
    #[must_use]
    pub fn setattr(self, stateid: Stateid4, obj_attributes: Fattr4) -> Self {
        self.op(ArgOp::Setattr { stateid, obj_attributes })
    }

    /// VERIFY: continue only if the attributes match.
    #[must_use]
    pub fn verify(self, obj_attributes: Fattr4) -> Self {
        self.op(ArgOp::Verify { obj_attributes })
    }

    /// NVERIFY: continue only if the attributes differ.
    #[must_use]
    pub fn nverify(self, obj_attributes: Fattr4) -> Self {
        self.op(ArgOp::Nverify { obj_attributes })
    }

    /// ACCESS: check `ACCESS4_*` rights.
    #[must_use]
    pub fn access(self, access: u32) -> Self {
        self.op(ArgOp::Access { access })
    }

    /// SECINFO: the security flavors a name accepts.
    #[must_use]
    pub fn secinfo(self, name: &(impl AsRef<[u8]> + ?Sized)) -> Self {
        self.op(ArgOp::Secinfo(name.as_ref().to_vec()))
    }

    /// `SECINFO_NO_NAME`: the security flavors of the current filehandle
    /// (`SECINFO_STYLE4_CURRENT_FH`, 0) or its parent
    /// (`SECINFO_STYLE4_PARENT`, 1).
    #[must_use]
    pub fn secinfo_no_name(self, style: u32) -> Self {
        self.op(ArgOp::SecinfoNoName { style })
    }

    /// READDIR: one page of a directory.
    #[must_use]
    pub fn readdir(self, cookie: u64, cookieverf: Verifier4, dircount: u32, maxcount: u32, attr_request: AttrRequest) -> Self {
        self.op(ArgOp::Readdir { cookie, cookieverf, dircount, maxcount, attr_request })
    }

    /// READLINK: the target of a symbolic link.
    #[must_use]
    pub fn readlink(self) -> Self {
        self.op(ArgOp::Readlink)
    }

    /// READ: read from a file.
    #[must_use]
    pub fn read(self, stateid: Stateid4, offset: u64, count: u32) -> Self {
        self.op(ArgOp::Read { stateid, offset, count })
    }

    /// WRITE: write to a file.
    #[must_use]
    pub fn write(self, stateid: Stateid4, offset: u64, stable: StableHow4, data: Vec<u8>) -> Self {
        self.op(ArgOp::Write { stateid, offset, stable, data })
    }

    /// COMMIT: flush unstable writes.
    #[must_use]
    pub fn commit(self, offset: u64, count: u32) -> Self {
        self.op(ArgOp::Commit { offset, count })
    }

    /// CREATE: create anything but a regular file.
    #[must_use]
    pub fn create(self, objtype: CreateType4, objname: &(impl AsRef<[u8]> + ?Sized), createattrs: Fattr4) -> Self {
        self.op(ArgOp::Create { objtype, objname: objname.as_ref().to_vec(), createattrs })
    }

    /// REMOVE: remove a name.
    #[must_use]
    pub fn remove(self, target: &(impl AsRef<[u8]> + ?Sized)) -> Self {
        self.op(ArgOp::Remove { target: target.as_ref().to_vec() })
    }

    /// RENAME: move a name from the saved directory to the current one.
    #[must_use]
    pub fn rename(self, oldname: &(impl AsRef<[u8]> + ?Sized), newname: &(impl AsRef<[u8]> + ?Sized)) -> Self {
        self.op(ArgOp::Rename { oldname: oldname.as_ref().to_vec(), newname: newname.as_ref().to_vec() })
    }

    /// LINK: hard-link the saved filehandle into the current directory.
    #[must_use]
    pub fn link(self, newname: &(impl AsRef<[u8]> + ?Sized)) -> Self {
        self.op(ArgOp::Link { newname: newname.as_ref().to_vec() })
    }

    /// OPEN: open or create a regular file.
    #[must_use]
    pub fn open(self, seqid: u32, share_access: u32, share_deny: u32, owner: OpenOwner4, openhow: OpenFlag4, claim: OpenClaim4) -> Self {
        self.op(ArgOp::Open { seqid, share_access, share_deny, owner, openhow, claim })
    }

    /// OPEN for reading, by name, as open-owner `nfswolf` of client 0 with
    /// sequence number 1: a probe of whether a file can be opened, for a
    /// client that has done SETCLIENTID and nothing else.
    #[must_use]
    pub fn open_read(self, name: &(impl AsRef<[u8]> + ?Sized)) -> Self {
        self.op(ArgOp::Open {
            seqid: 1,
            share_access: 1, // OPEN4_SHARE_ACCESS_READ
            share_deny: 0,   // OPEN4_SHARE_DENY_NONE
            owner: OpenOwner4 { clientid: 0, owner: b"nfswolf".to_vec() },
            openhow: OpenFlag4::NoCreate,
            claim: OpenClaim4::Null(name.as_ref().to_vec()),
        })
    }

    /// `OPEN_CONFIRM`: confirm an open-owner's first OPEN (NFSv4.0).
    #[must_use]
    pub fn open_confirm(self, stateid: Stateid4, seqid: u32) -> Self {
        self.op(ArgOp::OpenConfirm { stateid, seqid })
    }

    /// `OPEN_DOWNGRADE`: give up some of an open's access.
    #[must_use]
    pub fn open_downgrade(self, stateid: Stateid4, seqid: u32, share_access: u32, share_deny: u32) -> Self {
        self.op(ArgOp::OpenDowngrade { stateid, seqid, share_access, share_deny })
    }

    /// OPENATTR: step into the named-attribute directory.
    #[must_use]
    pub fn openattr(self, createdir: bool) -> Self {
        self.op(ArgOp::Openattr { createdir })
    }

    /// CLOSE: release an open.
    #[must_use]
    pub fn close(self, seqid: u32, stateid: Stateid4) -> Self {
        self.op(ArgOp::Close { seqid, stateid })
    }

    /// LOCK: take a byte-range lock.
    #[must_use]
    pub fn lock(self, locktype: LockType4, reclaim: bool, offset: u64, length: u64, locker: Locker4) -> Self {
        self.op(ArgOp::Lock { locktype, reclaim, offset, length, locker })
    }

    /// LOCKT: test whether a lock could be taken.
    #[must_use]
    pub fn lockt(self, locktype: LockType4, offset: u64, length: u64, owner: LockOwner4) -> Self {
        self.op(ArgOp::Lockt { locktype, offset, length, owner })
    }

    /// LOCKU: release a byte-range lock.
    #[must_use]
    pub fn locku(self, locktype: LockType4, seqid: u32, lock_stateid: Stateid4, offset: u64, length: u64) -> Self {
        self.op(ArgOp::Locku { locktype, seqid, lock_stateid, offset, length })
    }

    /// `RELEASE_LOCKOWNER`: forget a lock-owner (NFSv4.0).
    #[must_use]
    pub fn release_lockowner(self, lock_owner: LockOwner4) -> Self {
        self.op(ArgOp::ReleaseLockowner { lock_owner })
    }

    /// DELEGPURGE: discard delegations awaiting reclaim.
    #[must_use]
    pub fn delegpurge(self, clientid: u64) -> Self {
        self.op(ArgOp::Delegpurge { clientid })
    }

    /// DELEGRETURN: give a delegation back.
    #[must_use]
    pub fn delegreturn(self, stateid: Stateid4) -> Self {
        self.op(ArgOp::Delegreturn { stateid })
    }

    /// SETCLIENTID with callback program 0x40000000 over `tcp` to
    /// `callback_addr` and a fixed verifier, so repeated probes present the
    /// same client incarnation (NFSv4.0).
    ///
    /// `callback_addr` is a universal address, `h1.h2.h3.h4.p1.p2`: the
    /// server will connect to it to deliver callbacks (RFC 7530
    /// sec. 16.33.4).
    #[must_use]
    pub fn setclientid(self, client_name: &str, callback_addr: &str) -> Self {
        self.op(ArgOp::Setclientid {
            client_verifier: *b"nfswolf\0",
            client_id: client_name.as_bytes().to_vec(),
            // The first program number of the transient range
            // (RFC 5531 sec. 8.3), by convention the callback program.
            cb_program: 0x4000_0000,
            cb_netid: "tcp".to_owned(),
            cb_addr: callback_addr.to_owned(),
            callback_ident: 1,
        })
    }

    /// `SETCLIENTID_CONFIRM`: confirm a client ID (NFSv4.0).
    #[must_use]
    pub fn setclientid_confirm(self, clientid: u64, verifier: Verifier4) -> Self {
        self.op(ArgOp::SetclientidConfirm { clientid, verifier })
    }

    /// RENEW: renew a lease (NFSv4.0).
    #[must_use]
    pub fn renew(self, clientid: u64) -> Self {
        self.op(ArgOp::Renew { clientid })
    }

    /// `EXCHANGE_ID` with no flags and no state protection: enough to read
    /// the server's identity (NFSv4.1).
    ///
    /// A caller that only probes passes the same verifier every time, so the
    /// server sees one incarnation of `client_owner` and discards nothing.
    #[must_use]
    pub fn exchange_id(self, client_owner: &str, client_verifier: Verifier4) -> Self {
        self.op(ArgOp::ExchangeId { client_verifier, client_ownerid: client_owner.as_bytes().to_vec(), flags: 0, state_protect: StateProtect4A::None, impl_id: None })
    }

    /// `BACKCHANNEL_CTL`: update callback program and credentials (NFSv4.1).
    #[must_use]
    pub fn backchannel_ctl(self, cb_program: u32, sec_parms: Vec<CallbackSecParms4>) -> Self {
        self.op(ArgOp::BackchannelCtl { cb_program, sec_parms })
    }

    /// `BIND_CONN_TO_SESSION`: associate this connection with a session (NFSv4.1).
    #[must_use]
    pub fn bind_conn_to_session(self, sessionid: SessionId4, dir: ChannelDirFromClient4, use_rdma: bool) -> Self {
        self.op(ArgOp::BindConnToSession { sessionid, dir, use_rdma })
    }

    /// `CREATE_SESSION`: create a session for `clientid` (NFSv4.1).
    #[must_use]
    pub fn create_session(self, clientid: u64, sequence: u32, flags: u32, fore_chan: ChannelAttrs4, back_chan: ChannelAttrs4, cb_program: u32, sec_parms: Vec<CallbackSecParms4>) -> Self {
        self.op(ArgOp::CreateSession { clientid, sequence, flags, fore_chan, back_chan, cb_program, sec_parms })
    }

    /// `DESTROY_SESSION`: destroy a session (NFSv4.1).
    #[must_use]
    pub fn destroy_session(self, sessionid: SessionId4) -> Self {
        self.op(ArgOp::DestroySession { sessionid })
    }

    /// `FREE_STATEID`: free a stateid on the server (NFSv4.1).
    #[must_use]
    pub fn free_stateid(self, stateid: Stateid4) -> Self {
        self.op(ArgOp::FreeStateid { stateid })
    }

    /// `GET_DIR_DELEGATION`: request a directory delegation (NFSv4.1).
    #[must_use]
    pub fn get_dir_delegation(self, signal_deleg_avail: bool, notification_types: Vec<u32>, child_attr_delay: NfsTime4, dir_attr_delay: NfsTime4, child_attributes: Vec<u32>, dir_attributes: Vec<u32>) -> Self {
        self.op(ArgOp::GetDirDelegation { signal_deleg_avail, notification_types, child_attr_delay, dir_attr_delay, child_attributes, dir_attributes })
    }

    /// SEQUENCE: name the session and slot (NFSv4.1). Must be the first
    /// operation.
    #[must_use]
    pub fn sequence(self, sessionid: SessionId4, sequenceid: u32, slotid: u32, highest_slotid: u32, cachethis: bool) -> Self {
        self.op(ArgOp::Sequence { sessionid, sequenceid, slotid, highest_slotid, cachethis })
    }

    /// `SET_SSV`: update the secret state verifier (NFSv4.1).
    #[must_use]
    pub fn set_ssv(self, ssv: Vec<u8>, digest: Vec<u8>) -> Self {
        self.op(ArgOp::SetSsv { ssv, digest })
    }

    /// `TEST_STATEID`: check validity of stateids (NFSv4.1).
    #[must_use]
    pub fn test_stateid(self, stateids: Vec<Stateid4>) -> Self {
        self.op(ArgOp::TestStateid { stateids })
    }

    /// `WANT_DELEGATION`: ask for a delegation without opening (NFSv4.1).
    #[must_use]
    pub fn want_delegation(self, want: u32, claim: DelegClaim4) -> Self {
        self.op(ArgOp::WantDelegation { want, claim })
    }

    /// `DESTROY_CLIENTID`: destroy a client ID with no sessions (NFSv4.1).
    #[must_use]
    pub fn destroy_clientid(self, clientid: u64) -> Self {
        self.op(ArgOp::DestroyClientid { clientid })
    }

    /// `RECLAIM_COMPLETE`: signal completion of state reclaim (NFSv4.1).
    #[must_use]
    pub fn reclaim_complete(self, one_fs: bool) -> Self {
        self.op(ArgOp::ReclaimComplete { one_fs })
    }

    /// GETDEVICEINFO: how to reach a pNFS device (NFSv4.1).
    #[must_use]
    pub fn getdeviceinfo(self, deviceid: &DeviceId4, layout_type: LayoutType4) -> Self {
        self.op(ArgOp::Getdeviceinfo { deviceid: *deviceid, layout_type, maxcount: 65536, notify_types: Vec::new() })
    }

    /// GETDEVICELIST: the pNFS devices of a file system (NFSv4.1).
    #[must_use]
    pub fn getdevicelist(self, layout_type: LayoutType4) -> Self {
        self.op(ArgOp::Getdevicelist { layout_type, maxdevices: 256, cookie: 0, cookieverf: [0; 8] })
    }

    /// `LAYOUTGET`: obtain a pNFS layout segment (NFSv4.1).
    #[must_use]
    pub fn layoutget(self, signal_layout_avail: bool, layout_type: LayoutType4, iomode: LayoutIoMode4, offset: u64, length: u64, minlength: u64, stateid: Stateid4, maxcount: u32) -> Self {
        self.op(ArgOp::Layoutget { signal_layout_avail, layout_type, iomode, offset, length, minlength, stateid, maxcount })
    }

    /// `LAYOUTCOMMIT`: commit metadata after pNFS writes (NFSv4.1).
    #[must_use]
    pub fn layoutcommit(self, offset: u64, length: u64, reclaim: bool, stateid: Stateid4, last_write_offset: Option<u64>, time_modify: Option<NfsTime4>, layoutupdate: LayoutUpdate4) -> Self {
        self.op(ArgOp::Layoutcommit { offset, length, reclaim, stateid, last_write_offset, time_modify, layoutupdate })
    }

    /// `LAYOUTRETURN`: return pNFS layouts (NFSv4.1).
    #[must_use]
    pub fn layoutreturn(self, reclaim: bool, layout_type: LayoutType4, iomode: LayoutIoMode4, layoutreturn: LayoutReturn4) -> Self {
        self.op(ArgOp::Layoutreturn { reclaim, layout_type, iomode, layoutreturn })
    }

    /// `ALLOCATE`: preallocate space for a byte range (NFSv4.2).
    #[must_use]
    pub fn allocate(self, stateid: Stateid4, offset: u64, length: u64) -> Self {
        self.op(ArgOp::Allocate { stateid, offset, length })
    }

    /// `COPY`: server-side copy from saved FH to current FH (NFSv4.2).
    #[must_use]
    pub fn copy(self, src_stateid: Stateid4, dst_stateid: Stateid4, src_offset: u64, dst_offset: u64, count: u64, consecutive: bool, synchronous: bool, source_server: Vec<Netloc4>) -> Self {
        self.op(ArgOp::Copy { src_stateid, dst_stateid, src_offset, dst_offset, count, consecutive, synchronous, source_server })
    }

    /// `COPY_NOTIFY`: authorize inter-server copy from source server (NFSv4.2).
    #[must_use]
    pub fn copy_notify(self, src_stateid: Stateid4, destination_server: Netloc4) -> Self {
        self.op(ArgOp::CopyNotify { src_stateid, destination_server })
    }

    /// `DEALLOCATE`: punch a hole in a file (NFSv4.2).
    #[must_use]
    pub fn deallocate(self, stateid: Stateid4, offset: u64, length: u64) -> Self {
        self.op(ArgOp::Deallocate { stateid, offset, length })
    }

    /// `IO_ADVISE`: pass I/O usage hints (NFSv4.2).
    #[must_use]
    pub fn io_advise(self, stateid: Stateid4, offset: u64, count: u64, hints: Vec<u32>) -> Self {
        self.op(ArgOp::IoAdvise { stateid, offset, count, hints })
    }

    /// `LAYOUTERROR`: report pNFS data server errors (NFSv4.2).
    #[must_use]
    pub fn layouterror(self, offset: u64, length: u64, stateid: Stateid4, errors: Vec<DeviceError4>) -> Self {
        self.op(ArgOp::Layouterror { offset, length, stateid, errors })
    }

    /// `LAYOUTSTATS`: report pNFS layout I/O statistics (NFSv4.2).
    #[must_use]
    pub fn layoutstats(self, offset: u64, length: u64, stateid: Stateid4, read: IoInfo4, write: IoInfo4, deviceid: DeviceId4, layoutupdate: LayoutUpdate4) -> Self {
        self.op(ArgOp::Layoutstats { offset, length, stateid, read, write, deviceid, layoutupdate })
    }

    /// `OFFLOAD_CANCEL`: cancel an asynchronous offload or `COPY_NOTIFY` (NFSv4.2).
    #[must_use]
    pub fn offload_cancel(self, stateid: Stateid4) -> Self {
        self.op(ArgOp::OffloadCancel { stateid })
    }

    /// `OFFLOAD_STATUS`: query progress of an asynchronous offload (NFSv4.2).
    #[must_use]
    pub fn offload_status(self, stateid: Stateid4) -> Self {
        self.op(ArgOp::OffloadStatus { stateid })
    }

    /// `READ_PLUS`: sparse-aware read returning data and hole extents (NFSv4.2).
    #[must_use]
    pub fn read_plus(self, stateid: Stateid4, offset: u64, count: u32) -> Self {
        self.op(ArgOp::ReadPlus { stateid, offset, count })
    }

    /// `SEEK`: find next data or hole offset (NFSv4.2).
    #[must_use]
    pub fn seek(self, stateid: Stateid4, offset: u64, what: DataContent4) -> Self {
        self.op(ArgOp::Seek { stateid, offset, what })
    }

    /// `WRITE_SAME`: write a repeated application data block pattern (NFSv4.2).
    #[must_use]
    pub fn write_same(self, stateid: Stateid4, stable: StableHow4, adb: AppDataBlock4) -> Self {
        self.op(ArgOp::WriteSame { stateid, stable, adb })
    }

    /// `CLONE`: share blocks from saved FH into current FH (NFSv4.2).
    #[must_use]
    pub fn clone_range(self, src_stateid: Stateid4, dst_stateid: Stateid4, src_offset: u64, dst_offset: u64, count: u64) -> Self {
        self.op(ArgOp::Clone { src_stateid, dst_stateid, src_offset, dst_offset, count })
    }

    /// `GETXATTR`: read an extended attribute (RFC 8276, NFSv4.2).
    #[must_use]
    pub fn getxattr(self, name: &(impl AsRef<[u8]> + ?Sized)) -> Self {
        self.op(ArgOp::Getxattr { name: name.as_ref().to_vec() })
    }

    /// `SETXATTR`: write an extended attribute (RFC 8276, NFSv4.2).
    #[must_use]
    pub fn setxattr(self, option: SetxattrOption4, key: &(impl AsRef<[u8]> + ?Sized), value: Vec<u8>) -> Self {
        self.op(ArgOp::Setxattr { option, key: key.as_ref().to_vec(), value })
    }

    /// `LISTXATTRS`: list extended attribute names (RFC 8276, NFSv4.2).
    #[must_use]
    pub fn listxattrs(self, cookie: u64, maxcount: u32) -> Self {
        self.op(ArgOp::Listxattrs { cookie, maxcount })
    }

    /// `REMOVEXATTR`: delete an extended attribute (RFC 8276, NFSv4.2).
    #[must_use]
    pub fn removexattr(self, name: &(impl AsRef<[u8]> + ?Sized)) -> Self {
        self.op(ArgOp::Removexattr { name: name.as_ref().to_vec() })
    }

    /// `LAYOUT_WCC`: report data-server weak cache consistency attributes (RFC 9766, NFSv4.2).
    #[must_use]
    pub fn layout_wcc(self, stateid: Stateid4, layout_type: LayoutType4, body: Vec<u8>) -> Self {
        self.op(ArgOp::LayoutWcc { stateid, layout_type, body })
    }

    /// ILLEGAL: an operation number no server implements.
    #[must_use]
    pub fn illegal(self) -> Self {
        self.op(ArgOp::Illegal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minor_versions_follow_the_operation_numbers() {
        assert_eq!(ArgOp::Getfh.min_minor_version(), 0);
        assert_eq!(ArgOp::Illegal.min_minor_version(), 0);
        assert_eq!(ArgOp::ReclaimComplete { one_fs: false }.min_minor_version(), 1);
        assert_eq!(ArgOp::Seek { stateid: Stateid4::ANONYMOUS, offset: 0, what: DataContent4::Hole }.min_minor_version(), 2);
        assert_eq!(ArgOp::Removexattr { name: b"a".to_vec() }.min_minor_version(), 2);
        assert_eq!(min_minor_version(OP_BACKCHANNEL_CTL), 1);
        assert_eq!(min_minor_version(OP_RELEASE_LOCKOWNER), 0);
        assert_eq!(min_minor_version(OP_ALLOCATE), 2);
    }

    #[test]
    fn the_five_v40_only_operations_are_marked() {
        assert!(ArgOp::Renew { clientid: 1 }.removed_in_v41());
        assert!(ArgOp::OpenConfirm { stateid: Stateid4::ANONYMOUS, seqid: 1 }.removed_in_v41());
        assert!(ArgOp::SetclientidConfirm { clientid: 1, verifier: [0; 8] }.removed_in_v41());
        assert!(!ArgOp::Getfh.removed_in_v41());
        assert!(!ArgOp::Close { seqid: 0, stateid: Stateid4::ANONYMOUS }.removed_in_v41());
    }

    #[test]
    fn packed_size_is_what_pack_writes() {
        let ops = CompoundBuilder::new().putrootfh().lookup("a").putfh(vec![1, 2, 3]).read(Stateid4::ANONYMOUS, 0, 5).write(Stateid4::ANONYMOUS, 0, StableHow4::FileSync, vec![7; 5]).exchange_id("x", [7; 8]).build();
        for op in &ops {
            let mut buf = Vec::new();
            assert_eq!(op.pack(&mut buf).unwrap(), buf.len(), "{op:?}");
            assert_eq!(op.packed_size(), buf.len(), "{op:?}");
            assert_eq!(buf.len() % 4, 0, "{op:?}");
        }
        let args = CompoundArgs { tag: "t".to_owned(), minorversion: 2, ops };
        let mut buf = Vec::new();
        assert_eq!(args.pack(&mut buf).unwrap(), buf.len());
        assert_eq!(args.packed_size(), buf.len());
    }

    #[test]
    fn a_length_over_32_bits_fails_instead_of_truncating() {
        // A zero-sized element makes a vector longer than u32::MAX cheap.
        let mut e_buf = Vec::new();
        let mut e = Enc::new(&mut e_buf);
        e.len(usize::MAX);
        assert!(matches!(e.finish(), Err(onc_xdr::Error::ObjectTooLarge(_))));
    }
}
