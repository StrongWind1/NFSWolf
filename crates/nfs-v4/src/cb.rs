//! The NFSv4 callback program: what a server asks of its clients.
//!
//! An NFSv4 server calls its clients back -- to recall a delegation or a
//! layout, to report a finished copy, to say a lock is free. In NFSv4.0 it
//! opens a connection to an address the client gave in SETCLIENTID
//! ([RFC 7530] sec. 17-18); from NFSv4.1 on the calls ride a session's
//! backchannel, usually the client's own connection ([RFC 8881] sec. 19-20,
//! [RFC 7862] sec. 16).
//!
//! Either way the call is `CB_COMPOUND`, procedure 1 of a program number the
//! client chose. This module is the client's side of it:
//!
//! - [`CbCompoundArgs`] decodes the request and [`CbCompoundRes`] encodes the
//!   reply, every operation typed.
//! - [`CbHandler`] is what an application implements to act on callbacks.
//!   [`CbState`] is a ready-made one that validates each callback against
//!   the state the client holds and queues it as a [`CbEvent`].
//! - [`CallbackDispatcher`] runs a `CB_COMPOUND` against a handler, with the
//!   backchannel's slot table and reply cache, and answers at the RPC level
//!   too, so it can be handed to a transport as its callback service.
//!
//! [RFC 7530]: https://www.rfc-editor.org/rfc/rfc7530
//! [RFC 8881]: https://www.rfc-editor.org/rfc/rfc8881
//! [RFC 7862]: https://www.rfc-editor.org/rfc/rfc7862

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use onc_xdr::{Pack, Unpack};

use crate::attr::Fsid4;
use crate::session41::Nfs41Session;
use crate::wire::{AttrRequest, Fattr4, LockOwner4, Nfs4Status, NfsTime4, OpenDelegation4, Stateid4, Verifier4};
use crate::wire_v41::{ChannelAttrs4, DeviceId4, LayoutIoMode4, LayoutType4, SessionId4};
use crate::wire_v42::WriteResponse4;
use crate::xdr::{Dec, Enc, XdrDecode, counted_size, decode_exact};

// ---------------------------------------------------------------------------
// The callback program (RFC 8881 sec. 19)
// ---------------------------------------------------------------------------

/// Version of the callback program (`NFS_CB`).
pub const NFS_CB_VERSION: u32 = 1;
/// `CB_NULL`: procedure 0, which does nothing. Servers use it to test the
/// callback path.
pub const CB_PROC_NULL: u32 = 0;
/// `CB_COMPOUND`: procedure 1.
pub const CB_PROC_COMPOUND: u32 = 1;
/// The callback program number clients conventionally register: the first
/// of the transient range (RFC 5531 sec. 8.3).
pub const NFS4_CALLBACK_PROGRAM: u32 = 0x4000_0000;

/// `CB_GETATTR` (RFC 7530 sec. 18.1).
pub const OP_CB_GETATTR: u32 = 3;
/// `CB_RECALL` (RFC 7530 sec. 18.2).
pub const OP_CB_RECALL: u32 = 4;
/// `CB_LAYOUTRECALL` (RFC 8881 sec. 20.3).
pub const OP_CB_LAYOUTRECALL: u32 = 5;
/// `CB_NOTIFY` (RFC 8881 sec. 20.4).
pub const OP_CB_NOTIFY: u32 = 6;
/// `CB_PUSH_DELEG` (RFC 8881 sec. 20.5).
pub const OP_CB_PUSH_DELEG: u32 = 7;
/// `CB_RECALL_ANY` (RFC 8881 sec. 20.6).
pub const OP_CB_RECALL_ANY: u32 = 8;
/// `CB_RECALLABLE_OBJ_AVAIL` (RFC 8881 sec. 20.7).
pub const OP_CB_RECALLABLE_OBJ_AVAIL: u32 = 9;
/// `CB_RECALL_SLOT` (RFC 8881 sec. 20.8).
pub const OP_CB_RECALL_SLOT: u32 = 10;
/// `CB_SEQUENCE` (RFC 8881 sec. 20.9).
pub const OP_CB_SEQUENCE: u32 = 11;
/// `CB_WANTS_CANCELLED` (RFC 8881 sec. 20.10).
pub const OP_CB_WANTS_CANCELLED: u32 = 12;
/// `CB_NOTIFY_LOCK` (RFC 8881 sec. 20.11).
pub const OP_CB_NOTIFY_LOCK: u32 = 13;
/// `CB_NOTIFY_DEVICEID` (RFC 8881 sec. 20.12).
pub const OP_CB_NOTIFY_DEVICEID: u32 = 14;
/// `CB_OFFLOAD` (RFC 7862 sec. 16.1).
pub const OP_CB_OFFLOAD: u32 = 15;
/// `CB_ILLEGAL` (RFC 7530 sec. 18.3): the operation number a client answers
/// an unknown callback operation with.
pub const OP_CB_ILLEGAL: u32 = 10044;

/// The first minor version that defines callback operation `opnum`, or
/// `None` for a number no version defines.
#[must_use]
pub const fn cb_min_minor_version(opnum: u32) -> Option<u32> {
    match opnum {
        OP_CB_GETATTR | OP_CB_RECALL => Some(0),
        OP_CB_LAYOUTRECALL..=OP_CB_NOTIFY_DEVICEID => Some(1),
        OP_CB_OFFLOAD => Some(2),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Argument types
// ---------------------------------------------------------------------------

/// A request of the client's that a callback refers to
/// (`referring_call4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReferringCall4 {
    /// The request's sequence ID.
    pub sequenceid: u32,
    /// The slot it was sent on.
    pub slotid: u32,
}

/// Requests of one session that a callback refers to
/// (`referring_call_list4`, RFC 8881 sec. 2.10.6.3).
///
/// A server lists these when the callback concerns state a request created
/// whose reply the client may not have seen yet: the client should finish
/// processing those replies before acting on the callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferringCallList4 {
    /// The session.
    pub sessionid: SessionId4,
    /// The requests.
    pub calls: Vec<ReferringCall4>,
}

/// What a `CB_LAYOUTRECALL` recalls (`layoutrecall4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayoutRecall4 {
    /// Part of one file's layout (`LAYOUTRECALL4_FILE`, 1).
    File {
        /// The file.
        fh: Vec<u8>,
        /// First byte recalled.
        offset: u64,
        /// Bytes recalled; `u64::MAX` means to the end of the file.
        length: u64,
        /// The layout stateid, with the seqid the client should have
        /// reached before it acts.
        stateid: Stateid4,
    },
    /// Every layout on a file system (`LAYOUTRECALL4_FSID`, 2).
    Fsid(Fsid4),
    /// Every layout the client holds (`LAYOUTRECALL4_ALL`, 3).
    All,
}

/// One notification of a `CB_NOTIFY` or `CB_NOTIFY_DEVICEID` (`notify4`).
///
/// `mask` says which kinds of change `vals` describes; `vals` holds one
/// encoded value per bit set, in bit order. Decode them with
/// [`dir_changes`](Self::dir_changes) or
/// [`device_changes`](Self::device_changes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notify4 {
    /// Bits numbered by `notify_type4` or `notify_deviceid_type4`.
    pub mask: Vec<u32>,
    /// The encoded changes.
    pub vals: Vec<u8>,
}

/// A directory entry named by a notification (`notify_entry4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyEntry4 {
    /// The entry's name, as the bytes the server sent. A `component4` need
    /// not be UTF-8 on a file system that holds other names (RFC 8881
    /// sec. 14.4), and it has to match a READDIR entry's name byte for byte
    /// to say which entry changed.
    pub file: Vec<u8>,
    /// The attributes the delegation asked to be told about.
    pub attrs: Fattr4,
}

/// An entry that is gone (`notify_remove4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyRemove4 {
    /// The entry.
    pub old_entry: NotifyEntry4,
    /// Its READDIR cookie.
    pub old_entry_cookie: u64,
}

/// An entry that READDIR returns just before another (`prev_entry4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrevEntry4 {
    /// The entry.
    pub prev_entry: NotifyEntry4,
    /// Its READDIR cookie.
    pub prev_entry_cookie: u64,
}

/// An entry that appeared (`notify_add4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyAdd4 {
    /// The entry it replaced, when a rename overwrote one.
    pub old_entry: Option<NotifyRemove4>,
    /// The new entry.
    pub new_entry: NotifyEntry4,
    /// Its READDIR cookie, if the server has one.
    pub new_entry_cookie: Option<u64>,
    /// The entry READDIR returns before it, if there is one.
    pub prev_entry: Option<PrevEntry4>,
    /// The new entry is the last in the directory.
    pub last_entry: bool,
}

/// A change to a delegated directory, decoded from a [`Notify4`]
/// (RFC 8881 sec. 20.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirNotification {
    /// A child's attributes changed (`NOTIFY4_CHANGE_CHILD_ATTRS`).
    ChangeChildAttrs(NotifyEntry4),
    /// The directory's attributes changed (`NOTIFY4_CHANGE_DIR_ATTRS`).
    ChangeDirAttrs(NotifyEntry4),
    /// An entry was removed (`NOTIFY4_REMOVE_ENTRY`).
    RemoveEntry(NotifyRemove4),
    /// An entry was added (`NOTIFY4_ADD_ENTRY`).
    AddEntry(NotifyAdd4),
    /// An entry was renamed within the directory (`NOTIFY4_RENAME_ENTRY`).
    RenameEntry {
        /// The old entry.
        old_entry: NotifyRemove4,
        /// The new entry.
        new_entry: NotifyAdd4,
    },
    /// The cookie verifier changed (`NOTIFY4_CHANGE_COOKIE_VERIFIER`).
    ChangeCookieVerifier {
        /// The verifier before.
        old: Verifier4,
        /// The verifier now.
        new: Verifier4,
    },
}

/// A change to a pNFS device mapping, decoded from a [`Notify4`]
/// (RFC 8881 sec. 20.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceNotification {
    /// The device's address changed (`NOTIFY_DEVICEID4_CHANGE`).
    Change {
        /// The layout type.
        layout_type: LayoutType4,
        /// The device.
        deviceid: DeviceId4,
        /// The old address stops working at once, not when the layouts
        /// that use it are returned.
        immediate: bool,
    },
    /// The device is gone (`NOTIFY_DEVICEID4_DELETE`).
    Delete {
        /// The layout type.
        layout_type: LayoutType4,
        /// The device.
        deviceid: DeviceId4,
    },
}

fn decode_entry<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<NotifyEntry4> {
    Ok(NotifyEntry4 { file: d.opaque()?, attrs: d.get()? })
}

fn decode_remove<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<NotifyRemove4> {
    Ok(NotifyRemove4 { old_entry: decode_entry(d)?, old_entry_cookie: d.u64()? })
}

fn decode_add<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<NotifyAdd4> {
    // The three <1> arrays are counted arrays of at most one element
    // (RFC 8881 sec. 20.4.1).
    let old_entry = d.at_most_one(decode_remove)?;
    let new_entry = decode_entry(d)?;
    let new_entry_cookie = d.at_most_one(Dec::u64)?;
    let prev_entry = d.at_most_one(|d| Ok(PrevEntry4 { prev_entry: decode_entry(d)?, prev_entry_cookie: d.u64()? }))?;
    let last_entry = d.bool()?;
    Ok(NotifyAdd4 { old_entry, new_entry, new_entry_cookie, prev_entry, last_entry })
}

impl Notify4 {
    /// The directory changes this notification carries: one per bit of
    /// `mask`, in bit order.
    ///
    /// # Errors
    ///
    /// Returns an error when a bit names no `notify_type4`, or `vals` is
    /// not exactly the values the bits call for.
    pub fn dir_changes(&self) -> onc_xdr::Result<Vec<DirNotification>> {
        decode_exact(&self.vals, |d| {
            let mut out = Vec::new();
            for bit in crate::attr::bitmap_bits(&self.mask) {
                out.push(match bit {
                    0 => DirNotification::ChangeChildAttrs(decode_entry(d)?),
                    1 => DirNotification::ChangeDirAttrs(decode_entry(d)?),
                    2 => DirNotification::RemoveEntry(decode_remove(d)?),
                    3 => DirNotification::AddEntry(decode_add(d)?),
                    4 => DirNotification::RenameEntry { old_entry: decode_remove(d)?, new_entry: decode_add(d)? },
                    5 => DirNotification::ChangeCookieVerifier { old: d.fixed()?, new: d.fixed()? },
                    other => return Err(onc_xdr::Error::InvalidEnumValue(other)),
                });
            }
            Ok(out)
        })
    }

    /// The device changes this notification carries.
    ///
    /// RFC 8881 numbers the bits of `mask` by `notify_deviceid_type4`:
    /// bit 1 for a change, bit 2 for a deletion. The Linux client instead
    /// reads the first bitmap word as the type itself -- 1 for a change,
    /// 2 for a deletion -- and servers that want to work with it encode
    /// that way. The two readings disagree about a word of 2, so this
    /// decodes by the RFC when `vals` has exactly the bytes the RFC
    /// reading calls for, and otherwise by the one length that fits: 20
    /// bytes is a deletion, 24 a change.
    ///
    /// # Errors
    ///
    /// Returns an error when `vals` fits neither reading.
    pub fn device_changes(&self) -> onc_xdr::Result<Vec<DeviceNotification>> {
        const DELETE_LEN: usize = 4 + 16;
        const CHANGE_LEN: usize = DELETE_LEN + 4;
        let decode_change = |d: &mut Dec<'_, &[u8]>| Ok(DeviceNotification::Change { layout_type: LayoutType4::from_u32(d.u32()?), deviceid: d.fixed()?, immediate: d.bool()? });
        let decode_delete = |d: &mut Dec<'_, &[u8]>| Ok(DeviceNotification::Delete { layout_type: LayoutType4::from_u32(d.u32()?), deviceid: d.fixed()? });

        let bits: Vec<u32> = crate::attr::bitmap_bits(&self.mask).collect();
        let by_rfc: Option<usize> = bits.iter().try_fold(0usize, |acc, bit| {
            let item_len = match bit {
                1 => CHANGE_LEN,
                2 => DELETE_LEN,
                _ => return None,
            };
            acc.checked_add(item_len)
        });
        if !bits.is_empty() && by_rfc == Some(self.vals.len()) {
            return decode_exact(&self.vals, |d| bits.iter().map(|bit| if *bit == 1 { decode_change(d) } else { decode_delete(d) }).collect());
        }
        // Linux quirk: first word holds the type (1 = CHANGE, 2 = DELETE) or
        // the shifted bitmask (3 = CHANGE | DELETE).
        let word0 = self.mask.first().copied().unwrap_or(0);
        let tail_zero = self.mask.iter().skip(1).all(|w| *w == 0);
        if tail_zero {
            match (word0, self.vals.len()) {
                (1, CHANGE_LEN) => return decode_exact(&self.vals, |d| Ok(vec![decode_change(d)?])),
                (2, DELETE_LEN) => return decode_exact(&self.vals, |d| Ok(vec![decode_delete(d)?])),
                (3, len) if len == CHANGE_LEN + DELETE_LEN => return decode_exact(&self.vals, |d| Ok(vec![decode_change(d)?, decode_delete(d)?])),
                _ => {},
            }
        }
        Err(onc_xdr::Error::ObjectTooLarge(self.vals.len()))
    }
}

/// How an offloaded copy ended (`offload_info4`, RFC 7862 sec. 16.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OffloadInfo4 {
    /// It finished (`NFS4_OK`).
    Done(WriteResponse4),
    /// It failed part way.
    Failed {
        /// The status it failed with.
        status: Nfs4Status,
        /// Bytes copied before it failed.
        bytes_copied: u64,
    },
}

/// One operation of a `CB_COMPOUND` request (`nfs_cb_argop4`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CbArgOp {
    /// `CB_GETATTR` (op 3): the size and change attribute of a file the
    /// client holds a write delegation on, which only the client knows.
    Getattr {
        /// The file.
        fh: Vec<u8>,
        /// The attributes wanted.
        attr_request: AttrRequest,
    },
    /// `CB_RECALL` (op 4): give a delegation back.
    Recall {
        /// The delegation.
        stateid: Stateid4,
        /// The file is about to be truncated, so the client need not flush
        /// its data first.
        truncate: bool,
        /// The file.
        fh: Vec<u8>,
    },
    /// `CB_LAYOUTRECALL` (op 5): give layouts back.
    LayoutRecall {
        /// The layout type.
        layout_type: LayoutType4,
        /// The I/O mode recalled; `Any` for both.
        iomode: LayoutIoMode4,
        /// Whether the file's layout changed (RFC 8881 sec. 20.3.3). When
        /// true, the client MUST NOT flush dirty data through the data
        /// servers before returning (flush through the metadata server or
        /// fetch a new layout); when false, it may finish writing through
        /// the data servers first.
        changed: bool,
        /// What is recalled.
        recall: LayoutRecall4,
    },
    /// `CB_NOTIFY` (op 6): a delegated directory changed.
    Notify {
        /// The directory delegation.
        stateid: Stateid4,
        /// The directory.
        fh: Vec<u8>,
        /// The changes, in the order they happened.
        changes: Vec<Notify4>,
    },
    /// `CB_PUSH_DELEG` (op 7): a delegation the client asked to be told
    /// about is now offered.
    PushDeleg {
        /// The file.
        fh: Vec<u8>,
        /// The delegation.
        delegation: OpenDelegation4,
    },
    /// `CB_RECALL_ANY` (op 8): give back recallable state of the client's
    /// choosing until it holds no more than this.
    RecallAny {
        /// How many recallable objects the client may keep.
        objects_to_keep: u32,
        /// Which kinds to return: `RCA4_TYPE_MASK_*` bits.
        type_mask: Vec<u32>,
    },
    /// `CB_RECALLABLE_OBJ_AVAIL` (op 9): objects the server refused
    /// earlier for lack of resources can now be had.
    RecallableObjAvail {
        /// How many the client may now hold.
        objects_to_keep: u32,
        /// Which kinds: `RCA4_TYPE_MASK_*` bits.
        type_mask: Vec<u32>,
    },
    /// `CB_RECALL_SLOT` (op 10): use fewer fore-channel slots.
    RecallSlot {
        /// The highest slot the client should use from now on.
        target_highest_slotid: u32,
    },
    /// `CB_SEQUENCE` (op 11): name the session and backchannel slot the
    /// `CB_COMPOUND` runs in. Always first in NFSv4.1 and later.
    Sequence {
        /// The session.
        sessionid: SessionId4,
        /// The slot's sequence number for this request.
        sequenceid: u32,
        /// The slot.
        slotid: u32,
        /// The highest slot the server has a request outstanding on.
        highest_slotid: u32,
        /// The client must keep the reply for replay.
        cachethis: bool,
        /// Requests of the client's this callback depends on.
        referring_call_lists: Vec<ReferringCallList4>,
    },
    /// `CB_WANTS_CANCELLED` (op 12): the server has dropped the client's
    /// standing requests for delegations.
    WantsCancelled {
        /// Wants registered because of contention are cancelled.
        contended_wants_cancelled: bool,
        /// Wants registered because of resource limits are cancelled.
        resourced_wants_cancelled: bool,
    },
    /// `CB_NOTIFY_LOCK` (op 13): a lock the client was denied may now be
    /// available.
    NotifyLock {
        /// The file.
        fh: Vec<u8>,
        /// The lock-owner that was denied.
        lock_owner: LockOwner4,
    },
    /// `CB_NOTIFY_DEVICEID` (op 14): pNFS device mappings changed.
    NotifyDeviceid {
        /// The changes.
        changes: Vec<Notify4>,
    },
    /// `CB_OFFLOAD` (op 15): a copy that was running in the background has
    /// ended.
    Offload {
        /// The destination file.
        fh: Vec<u8>,
        /// The copy's stateid, as COPY returned it.
        stateid: Stateid4,
        /// How it ended.
        info: OffloadInfo4,
    },
    /// An operation number this client does not know. Its arguments cannot
    /// be skipped, so it is always the last operation decoded; the reply to
    /// it is `CB_ILLEGAL` with `NFS4ERR_OP_ILLEGAL`.
    Illegal(u32),
}

impl CbArgOp {
    /// The operation number.
    #[must_use]
    pub const fn opnum(&self) -> u32 {
        match self {
            Self::Getattr { .. } => OP_CB_GETATTR,
            Self::Recall { .. } => OP_CB_RECALL,
            Self::LayoutRecall { .. } => OP_CB_LAYOUTRECALL,
            Self::Notify { .. } => OP_CB_NOTIFY,
            Self::PushDeleg { .. } => OP_CB_PUSH_DELEG,
            Self::RecallAny { .. } => OP_CB_RECALL_ANY,
            Self::RecallableObjAvail { .. } => OP_CB_RECALLABLE_OBJ_AVAIL,
            Self::RecallSlot { .. } => OP_CB_RECALL_SLOT,
            Self::Sequence { .. } => OP_CB_SEQUENCE,
            Self::WantsCancelled { .. } => OP_CB_WANTS_CANCELLED,
            Self::NotifyLock { .. } => OP_CB_NOTIFY_LOCK,
            Self::NotifyDeviceid { .. } => OP_CB_NOTIFY_DEVICEID,
            Self::Offload { .. } => OP_CB_OFFLOAD,
            Self::Illegal(opnum) => *opnum,
        }
    }
}

fn decode_notify<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Notify4> {
    Ok(Notify4 { mask: d.bitmap()?, vals: d.opaque()? })
}

impl XdrDecode for CbArgOp {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(match d.u32()? {
            OP_CB_GETATTR => Self::Getattr { fh: d.opaque()?, attr_request: d.get()? },
            OP_CB_RECALL => Self::Recall { stateid: d.stateid()?, truncate: d.bool()?, fh: d.opaque()? },
            OP_CB_LAYOUTRECALL => {
                let layout_type = LayoutType4::from_u32(d.u32()?);
                let iomode = LayoutIoMode4::from_u32(d.u32()?);
                let changed = d.bool()?;
                let recall = match d.u32()? {
                    1 => LayoutRecall4::File { fh: d.opaque()?, offset: d.u64()?, length: d.u64()?, stateid: d.stateid()? },
                    2 => LayoutRecall4::Fsid(Fsid4 { major: d.u64()?, minor: d.u64()? }),
                    3 => LayoutRecall4::All,
                    other => return Err(onc_xdr::Error::InvalidEnumValue(other)),
                };
                Self::LayoutRecall { layout_type, iomode, changed, recall }
            },
            OP_CB_NOTIFY => Self::Notify { stateid: d.stateid()?, fh: d.opaque()?, changes: d.list(decode_notify)? },
            OP_CB_PUSH_DELEG => Self::PushDeleg { fh: d.opaque()?, delegation: d.dec()? },
            OP_CB_RECALL_ANY => Self::RecallAny { objects_to_keep: d.u32()?, type_mask: d.bitmap()? },
            OP_CB_RECALLABLE_OBJ_AVAIL => Self::RecallableObjAvail { objects_to_keep: d.u32()?, type_mask: d.bitmap()? },
            OP_CB_RECALL_SLOT => Self::RecallSlot { target_highest_slotid: d.u32()? },
            OP_CB_SEQUENCE => Self::Sequence {
                sessionid: d.fixed()?,
                sequenceid: d.u32()?,
                slotid: d.u32()?,
                highest_slotid: d.u32()?,
                cachethis: d.bool()?,
                referring_call_lists: d.list(|d| Ok(ReferringCallList4 { sessionid: d.fixed()?, calls: d.list(|d| Ok(ReferringCall4 { sequenceid: d.u32()?, slotid: d.u32()? }))? }))?,
            },
            OP_CB_WANTS_CANCELLED => Self::WantsCancelled { contended_wants_cancelled: d.bool()?, resourced_wants_cancelled: d.bool()? },
            OP_CB_NOTIFY_LOCK => Self::NotifyLock { fh: d.opaque()?, lock_owner: d.get()? },
            OP_CB_NOTIFY_DEVICEID => Self::NotifyDeviceid { changes: d.list(decode_notify)? },
            OP_CB_OFFLOAD => {
                let fh = d.opaque()?;
                let stateid = d.stateid()?;
                // offload_info4: the status, then a write response on
                // success or the bytes copied on failure.
                let info = match d.u32()? {
                    0 => OffloadInfo4::Done(d.dec()?),
                    status => OffloadInfo4::Failed { status: Nfs4Status::from_u32(status), bytes_copied: d.u64()? },
                };
                Self::Offload { fh, stateid, info }
            },
            other => Self::Illegal(other),
        })
    }
}

/// A `CB_COMPOUND` request (`CB_COMPOUND4args`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CbCompoundArgs {
    /// A label to echo in the reply.
    pub tag: String,
    /// The minor version the callback is for.
    pub minorversion: u32,
    /// In NFSv4.0, the `callback_ident` the client gave in SETCLIENTID, so
    /// it can tell which of its client IDs is meant. Zero from NFSv4.1 on.
    pub callback_ident: u32,
    /// The operations. When the request held an operation this client does
    /// not know, the list ends with it as [`CbArgOp::Illegal`] and whatever
    /// followed is dropped: nothing after an unknown operation can be
    /// decoded, and the client stops there anyway.
    pub ops: Vec<CbArgOp>,
}

impl Unpack for CbCompoundArgs {
    fn unpack(input: &mut impl Read) -> onc_xdr::Result<(Self, usize)> {
        let mut d = Dec::new(input);
        let tag = d.string()?;
        let minorversion = d.u32()?;
        let callback_ident = d.u32()?;
        let count = d.u32()? as usize;
        let mut ops = onc_xdr::vec_with_capacity::<CbArgOp>(count);
        for _ in 0..count {
            let op = CbArgOp::decode(&mut d)?;
            let stop = matches!(op, CbArgOp::Illegal(_));
            ops.push(op);
            if stop {
                break;
            }
        }
        Ok((Self { tag, minorversion, callback_ident, ops }, d.consumed()))
    }
}

// ---------------------------------------------------------------------------
// Result types
// ---------------------------------------------------------------------------

/// What one callback operation returns beyond its status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CbResData {
    /// Nothing: every operation but the two below, and any failure.
    None,
    /// `CB_GETATTR`: the attributes.
    Getattr(Fattr4),
    /// `CB_SEQUENCE`: the slot's state after this request.
    Sequence {
        /// The session, echoed.
        sessionid: SessionId4,
        /// The sequence number, echoed.
        sequenceid: u32,
        /// The slot, echoed.
        slotid: u32,
        /// The highest slot the client will accept a callback on.
        highest_slotid: u32,
        /// The highest slot the client would like the server to use.
        target_highest_slotid: u32,
    },
}

/// One operation's result in a `CB_COMPOUND` reply (`nfs_cb_resop4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CbResOp {
    /// The operation number; `OP_CB_ILLEGAL` in answer to an unknown one.
    pub opnum: u32,
    /// Its status.
    pub status: Nfs4Status,
    /// What it returned, on success.
    pub data: CbResData,
}

impl CbResOp {
    /// A result with a status and nothing else.
    #[must_use]
    pub const fn status(opnum: u32, status: Nfs4Status) -> Self {
        Self { opnum, status, data: CbResData::None }
    }

    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.opnum);
        e.u32(self.status.as_u32());
        // A body follows only a success: the unions' other arms are void.
        if self.status == Nfs4Status::Ok {
            match &self.data {
                CbResData::None => {},
                CbResData::Getattr(attrs) => e.put(attrs),
                CbResData::Sequence { sessionid, sequenceid, slotid, highest_slotid, target_highest_slotid } => {
                    e.fixed(sessionid);
                    e.u32(*sequenceid);
                    e.u32(*slotid);
                    e.u32(*highest_slotid);
                    e.u32(*target_highest_slotid);
                },
            }
        }
    }
}

/// A `CB_COMPOUND` reply (`CB_COMPOUND4res`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CbCompoundRes {
    /// The status of the last operation that ran.
    pub status: Nfs4Status,
    /// The request's tag, echoed.
    pub tag: String,
    /// One result per operation that ran.
    pub results: Vec<CbResOp>,
}

impl Pack for CbCompoundRes {
    counted_size!();

    fn pack(&self, out: &mut impl Write) -> onc_xdr::Result<usize> {
        let mut e = Enc::new(out);
        e.u32(self.status.as_u32());
        e.string(&self.tag);
        e.list(&self.results, |e, r| r.encode(e));
        e.finish()
    }
}

// ---------------------------------------------------------------------------
// Handling callbacks
// ---------------------------------------------------------------------------

/// What a client does when called back.
///
/// Every method has a default that answers `NFS4ERR_NOTSUPP`, which tells
/// the server the client does not implement that callback. A client that
/// accepts delegations must implement [`recall`](Self::recall), and one
/// that accepts layouts [`layout_recall`](Self::layout_recall): a server
/// that cannot recall what it handed out will revoke it instead.
///
/// The methods run on whatever task is reading the connection, so they
/// should record what was asked and return. The usual answer to a recall
/// is `NFS4_OK` -- "I will return it" -- with the DELEGRETURN or
/// LAYOUTRETURN sent afterwards on the fore channel. [`CbState`] does
/// exactly that.
pub trait CbHandler: Send + Sync {
    /// `CB_GETATTR`: attributes of a file the client holds a write
    /// delegation on.
    ///
    /// # Errors
    ///
    /// `NFS4ERR_BADHANDLE` when the client holds no such delegation.
    fn getattr(&self, _fh: &[u8], _attr_request: &AttrRequest) -> Result<Fattr4, Nfs4Status> {
        Err(Nfs4Status::NotSupp)
    }

    /// `CB_RECALL`: the server wants a delegation back.
    fn recall(&self, _stateid: &Stateid4, _truncate: bool, _fh: &[u8]) -> Nfs4Status {
        Nfs4Status::NotSupp
    }

    /// `CB_LAYOUTRECALL`: the server wants layouts back.
    fn layout_recall(&self, _layout_type: LayoutType4, _iomode: LayoutIoMode4, _changed: bool, _recall: &LayoutRecall4) -> Nfs4Status {
        Nfs4Status::NotSupp
    }

    /// `CB_NOTIFY`: a delegated directory changed.
    fn notify(&self, _stateid: &Stateid4, _fh: &[u8], _changes: &[Notify4]) -> Nfs4Status {
        Nfs4Status::NotSupp
    }

    /// `CB_PUSH_DELEG`: a delegation is offered.
    fn push_deleg(&self, _fh: &[u8], _delegation: &OpenDelegation4) -> Nfs4Status {
        Nfs4Status::NotSupp
    }

    /// `CB_RECALL_ANY`: the server wants some recallable state back.
    fn recall_any(&self, _objects_to_keep: u32, _type_mask: &[u32]) -> Nfs4Status {
        Nfs4Status::NotSupp
    }

    /// `CB_RECALLABLE_OBJ_AVAIL`: recallable objects can be had again.
    fn recallable_obj_avail(&self, _objects_to_keep: u32, _type_mask: &[u32]) -> Nfs4Status {
        Nfs4Status::NotSupp
    }

    /// `CB_RECALL_SLOT`: the server wants the client to use fewer slots.
    fn recall_slot(&self, _target_highest_slotid: u32) -> Nfs4Status {
        Nfs4Status::NotSupp
    }

    /// `CB_WANTS_CANCELLED`: standing delegation requests were dropped.
    fn wants_cancelled(&self, _contended: bool, _resourced: bool) -> Nfs4Status {
        Nfs4Status::NotSupp
    }

    /// `CB_NOTIFY_LOCK`: a denied lock may now be available.
    fn notify_lock(&self, _fh: &[u8], _lock_owner: &LockOwner4) -> Nfs4Status {
        Nfs4Status::NotSupp
    }

    /// `CB_NOTIFY_DEVICEID`: pNFS device mappings changed.
    fn notify_deviceid(&self, _changes: &[Notify4]) -> Nfs4Status {
        Nfs4Status::NotSupp
    }

    /// `CB_OFFLOAD`: a background copy ended.
    fn offload(&self, _fh: &[u8], _stateid: &Stateid4, _info: &OffloadInfo4) -> Nfs4Status {
        Nfs4Status::NotSupp
    }

    /// Whether the client is still waiting for the reply to any of these
    /// requests of its own (RFC 8881 sec. 2.10.6.3).
    ///
    /// A callback that refers to a request may overtake that request's
    /// reply. Answering true makes the dispatcher return `NFS4ERR_DELAY`,
    /// so the server sends the callback again once the client has caught
    /// up. The default says the client is never behind, which is true of a
    /// client that sends one request at a time.
    fn referring_calls_pending(&self, _lists: &[ReferringCallList4]) -> bool {
        false
    }
}

impl<H: CbHandler + ?Sized> CbHandler for Arc<H> {
    fn getattr(&self, fh: &[u8], attr_request: &AttrRequest) -> Result<Fattr4, Nfs4Status> {
        (**self).getattr(fh, attr_request)
    }

    fn recall(&self, stateid: &Stateid4, truncate: bool, fh: &[u8]) -> Nfs4Status {
        (**self).recall(stateid, truncate, fh)
    }

    fn layout_recall(&self, layout_type: LayoutType4, iomode: LayoutIoMode4, changed: bool, recall: &LayoutRecall4) -> Nfs4Status {
        (**self).layout_recall(layout_type, iomode, changed, recall)
    }

    fn notify(&self, stateid: &Stateid4, fh: &[u8], changes: &[Notify4]) -> Nfs4Status {
        (**self).notify(stateid, fh, changes)
    }

    fn push_deleg(&self, fh: &[u8], delegation: &OpenDelegation4) -> Nfs4Status {
        (**self).push_deleg(fh, delegation)
    }

    fn recall_any(&self, objects_to_keep: u32, type_mask: &[u32]) -> Nfs4Status {
        (**self).recall_any(objects_to_keep, type_mask)
    }

    fn recallable_obj_avail(&self, objects_to_keep: u32, type_mask: &[u32]) -> Nfs4Status {
        (**self).recallable_obj_avail(objects_to_keep, type_mask)
    }

    fn recall_slot(&self, target_highest_slotid: u32) -> Nfs4Status {
        (**self).recall_slot(target_highest_slotid)
    }

    fn wants_cancelled(&self, contended: bool, resourced: bool) -> Nfs4Status {
        (**self).wants_cancelled(contended, resourced)
    }

    fn notify_lock(&self, fh: &[u8], lock_owner: &LockOwner4) -> Nfs4Status {
        (**self).notify_lock(fh, lock_owner)
    }

    fn notify_deviceid(&self, changes: &[Notify4]) -> Nfs4Status {
        (**self).notify_deviceid(changes)
    }

    fn offload(&self, fh: &[u8], stateid: &Stateid4, info: &OffloadInfo4) -> Nfs4Status {
        (**self).offload(fh, stateid, info)
    }

    fn referring_calls_pending(&self, lists: &[ReferringCallList4]) -> bool {
        (**self).referring_calls_pending(lists)
    }
}

/// A handler that implements no callback: every operation answers
/// `NFS4ERR_NOTSUPP`. Enough to keep a backchannel alive for a client that
/// holds nothing recallable.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoCallbacks;

impl CbHandler for NoCallbacks {}

// ---------------------------------------------------------------------------
// CbState: the client's recallable state, and a queue of what was asked
// ---------------------------------------------------------------------------

/// Something a server asked for by callback, queued by [`CbState`] for the
/// client to act on.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CbEvent {
    /// Return this delegation (DELEGRETURN).
    Recall {
        /// The delegation.
        stateid: Stateid4,
        /// The file.
        fh: Vec<u8>,
        /// The file is about to be truncated.
        truncate: bool,
    },
    /// Return these layouts (LAYOUTRETURN).
    LayoutRecall {
        /// The layout type.
        layout_type: LayoutType4,
        /// The I/O mode recalled.
        iomode: LayoutIoMode4,
        /// The layout changed.
        changed: bool,
        /// What is recalled.
        recall: LayoutRecall4,
    },
    /// A delegated directory changed.
    Notify {
        /// The directory delegation.
        stateid: Stateid4,
        /// The directory.
        fh: Vec<u8>,
        /// The changes.
        changes: Vec<Notify4>,
    },
    /// A delegation is offered.
    PushDeleg {
        /// The file.
        fh: Vec<u8>,
        /// The delegation.
        delegation: OpenDelegation4,
    },
    /// Return recallable state until no more than this is held.
    RecallAny {
        /// How many objects the client may keep.
        objects_to_keep: u32,
        /// Which kinds.
        type_mask: Vec<u32>,
    },
    /// Recallable objects can be had again.
    RecallableObjAvail {
        /// How many the client may hold.
        objects_to_keep: u32,
        /// Which kinds.
        type_mask: Vec<u32>,
    },
    /// Use no slot above this.
    RecallSlot {
        /// The highest slot to use.
        target_highest_slotid: u32,
    },
    /// Standing delegation requests were dropped.
    WantsCancelled {
        /// Those registered because of contention.
        contended: bool,
        /// Those registered because of resource limits.
        resourced: bool,
    },
    /// A denied lock may now be available: try again.
    NotifyLock {
        /// The file.
        fh: Vec<u8>,
        /// The lock-owner that was denied.
        lock_owner: LockOwner4,
    },
    /// pNFS device mappings changed.
    NotifyDeviceid {
        /// The changes.
        changes: Vec<Notify4>,
    },
    /// A background copy ended.
    Offload {
        /// The destination file.
        fh: Vec<u8>,
        /// The copy's stateid.
        stateid: Stateid4,
        /// How it ended.
        info: OffloadInfo4,
    },
}

/// Attributes a client reports to `CB_GETATTR` for a file it holds a
/// delegation on (RFC 7530 sec. 18.1.4, RFC 9754 sec. 5).
///
/// For a classic write delegation, `size` and `change` are set; under
/// RFC 9754 delegated timestamps, `time_deleg_access` and/or
/// `time_deleg_modify` may also be reported (including on a read
/// delegation with `OPEN_DELEGATE_READ_ATTRS_DELEG`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DelegatedAttrs {
    /// The file's size as the client has it (`FATTR4_SIZE`).
    pub size: Option<u64>,
    /// The change attribute as the client has it (`FATTR4_CHANGE`): the
    /// server's value, advanced if the client has modified the file.
    pub change: Option<u64>,
    /// Delegated access time (`FATTR4_TIME_DELEG_ACCESS`, RFC 9754 sec. 5).
    pub time_deleg_access: Option<NfsTime4>,
    /// Delegated modify time (`FATTR4_TIME_DELEG_MODIFY`, RFC 9754 sec. 5).
    pub time_deleg_modify: Option<NfsTime4>,
}

impl DelegatedAttrs {
    /// Attributes for a write delegation (`size` and `change`).
    #[must_use]
    pub const fn write(size: u64, change: u64) -> Self {
        Self { size: Some(size), change: Some(change), time_deleg_access: None, time_deleg_modify: None }
    }

    /// Attributes for a read delegation with delegated access time
    /// (`OPEN_DELEGATE_READ_ATTRS_DELEG`, RFC 9754 sec. 5).
    #[must_use]
    pub const fn read_access_time(time_deleg_access: NfsTime4) -> Self {
        Self { size: None, change: None, time_deleg_access: Some(time_deleg_access), time_deleg_modify: None }
    }

    /// Attach RFC 9754 delegated timestamps.
    #[must_use]
    pub const fn with_deleg_times(mut self, access: Option<NfsTime4>, modify: Option<NfsTime4>) -> Self {
        self.time_deleg_access = access;
        self.time_deleg_modify = modify;
        self
    }
}

/// A layout segment tracked by [`CbState`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct HeldLayout {
    /// `LayoutType4::Unknown(0)` is a wildcard registered by [`CbState::hold_layout`].
    layout_type: LayoutType4,
    iomode: LayoutIoMode4,
    stateid: Option<Stateid4>,
    offset: u64,
    length: u64,
}

impl HeldLayout {
    fn matches_type_and_mode(&self, layout_type: LayoutType4, iomode: LayoutIoMode4) -> bool {
        let type_ok = self.layout_type == LayoutType4::Unknown(0) || self.layout_type == layout_type;
        let mode_ok = iomode == LayoutIoMode4::Any || self.iomode == LayoutIoMode4::Any || self.iomode == iomode;
        type_ok && mode_ok
    }
}

const fn is_valid_rca4_bit(bit: u32) -> bool {
    // RFC 8881 sec. 20.6.1 (0..=4, 12..=15), RFC 5664 sec. 11 (8..=9),
    // RFC 8435 sec. 9 (16..=17).
    matches!(bit, 0..=4 | 8..=9 | 12..=17)
}

const fn ranges_overlap(a_off: u64, a_len: u64, b_off: u64, b_len: u64) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }
    let a_start = a_off as u128;
    let a_end = a_start + (a_len as u128);
    let b_start = b_off as u128;
    let b_end = b_start + (b_len as u128);
    a_start < b_end && b_start < a_end
}

#[derive(Debug, Default)]
struct CbStateInner {
    events: VecDeque<CbEvent>,
    /// The `other` field of each delegation stateid held, mapped to its
    /// optional filehandle when registered via `hold_delegation_for`.
    delegations: HashMap<[u8; 12], Option<Vec<u8>>>,
    /// Held layouts by filehandle.
    layouts: HashMap<Vec<u8>, Vec<HeldLayout>>,
    /// Known pNFS device IDs.
    devices: HashSet<DeviceId4>,
    /// What `CB_GETATTR` reports, by filehandle.
    write_delegated: HashMap<Vec<u8>, DelegatedAttrs>,
    /// The sessions whose requests a callback may refer to.
    sessions: Vec<Arc<Nfs41Session>>,
    /// The recalls accepted and not yet answered, as they were queued.
    unanswered: Vec<CbEvent>,
}

/// A [`CbHandler`] that checks each callback against what the client holds
/// and queues it.
///
/// The client tells it what it holds -- [`hold_delegation`](Self::hold_delegation)
/// when an OPEN grants one, [`hold_layout`](Self::hold_layout) after a
/// LAYOUTGET -- and it answers callbacks the way the RFCs ask: a recall of
/// something held is accepted and queued, a recall of something not held is
/// refused with the status that says so. The client drains the queue with
/// [`next_event`](Self::next_event) and does what was asked on the fore
/// channel.
///
/// A callback can overtake the reply that tells the client what it is
/// about: the recall of a delegation before the OPEN reply granting it, the
/// result of a copy before the COPY reply naming it. Given the session
/// ([`watch_session`](Self::watch_session)), a callback whose referring
/// calls name a request still in flight is answered `NFS4ERR_DELAY` and
/// comes again (RFC 8881 sec. 2.10.6.3). Not every server lists referring
/// calls, and the client's own record of what it holds trails the reply by
/// a moment either way, so: a recall of something not yet recorded is
/// refused with `NFS4ERR_BAD_STATEID`, which a server answers by recalling
/// again, and the result of a copy is always kept, because no server sends
/// that twice.
///
/// A server may also repeat a recall until it is answered -- the Linux
/// server sends `CB_LAYOUTRECALL` again every 10 ms until the layout is
/// back. A recall is queued once: its repeats are accepted and dropped,
/// until the client says it has given the thing back
/// ([`release_delegation`](Self::release_delegation),
/// [`release_layout`](Self::release_layout)), after which a repeat is told
/// there is nothing left to recall.
#[derive(Debug, Default)]
pub struct CbState {
    inner: Mutex<CbStateInner>,
}

impl CbState {
    /// An empty state: nothing held, nothing queued.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, CbStateInner> {
        // A panic while holding the lock leaves the maps as they were
        // between two inserts or removes, which is still a valid state.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The oldest callback not yet handed out, if any.
    pub fn next_event(&self) -> Option<CbEvent> {
        self.lock().events.pop_front()
    }

    /// Every queued callback, oldest first.
    pub fn drain_events(&self) -> Vec<CbEvent> {
        self.lock().events.drain(..).collect()
    }

    /// How many callbacks are queued.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.lock().events.len()
    }

    /// Record a delegation the client now holds.
    pub fn hold_delegation(&self, stateid: &Stateid4) {
        let _old = self.lock().delegations.insert(stateid.other, None);
    }

    /// Record a delegation bound to filehandle `fh`, so `CB_RECALL` and
    /// `CB_NOTIFY` can return `NFS4ERR_BADHANDLE` if a recall names the
    /// wrong filehandle (RFC 7530 sec. 18.2.4, RFC 8881 sec. 20.2.3).
    pub fn hold_delegation_for(&self, stateid: &Stateid4, fh: &[u8]) {
        let _old = self.lock().delegations.insert(stateid.other, Some(fh.to_vec()));
    }

    /// Forget a delegation, once it has been returned.
    pub fn release_delegation(&self, stateid: &Stateid4) {
        let mut inner = self.lock();
        let _was = inner.delegations.remove(&stateid.other);
        inner.unanswered.retain(|event| !matches!(event, CbEvent::Recall { stateid: recalled, .. } if recalled.other == stateid.other));
    }

    /// Whether the client holds this delegation.
    #[must_use]
    pub fn holds_delegation(&self, stateid: &Stateid4) -> bool {
        self.lock().delegations.contains_key(&stateid.other)
    }

    /// Record what `CB_GETATTR` should report for a file the client holds a
    /// delegation on. Call again whenever the client's view changes.
    pub fn set_delegated_attrs(&self, fh: &[u8], attrs: DelegatedAttrs) {
        let _old = self.lock().write_delegated.insert(fh.to_vec(), attrs);
    }

    /// Stop answering `CB_GETATTR` for a file.
    pub fn clear_delegated_attrs(&self, fh: &[u8]) {
        let _old = self.lock().write_delegated.remove(fh);
    }

    /// Record a layout the client now holds for a file (matching any layout
    /// type, I/O mode, range, and stateid).
    pub fn hold_layout(&self, fh: &[u8]) {
        self.lock().layouts.entry(fh.to_vec()).or_default().push(HeldLayout { layout_type: LayoutType4::Unknown(0), iomode: LayoutIoMode4::Any, stateid: None, offset: 0, length: u64::MAX });
    }

    /// Record a specific layout segment with its type, I/O mode, stateid,
    /// and byte range so `CB_LAYOUTRECALL` validates layout type, I/O mode,
    /// range overlap, and RFC 8881 sec. 12.5.5.2.1.2 `seqid` ordering.
    pub fn hold_layout_state(&self, fh: &[u8], layout_type: LayoutType4, iomode: LayoutIoMode4, stateid: Stateid4, offset: u64, length: u64) {
        let mut inner = self.lock();
        let entries = inner.layouts.entry(fh.to_vec()).or_default();
        // Update stored seqid on existing segments sharing the same layout stateid.
        for existing in entries.iter_mut() {
            if let Some(sid) = &mut existing.stateid
                && sid.other == stateid.other
                && Stateid4::cmp_seqid(stateid.seqid, sid.seqid) == Ordering::Greater
            {
                sid.seqid = stateid.seqid;
            }
        }
        entries.push(HeldLayout { layout_type, iomode, stateid: Some(stateid), offset, length });
    }

    /// Forget a file's layouts, once they have been returned.
    pub fn release_layout(&self, fh: &[u8]) {
        let mut inner = self.lock();
        let _old = inner.layouts.remove(fh);
        let all_gone = inner.layouts.is_empty();
        // Remove file-specific recalls for `fh`, and only retire Fsid/All
        // recalls once no layouts remain held.
        inner.unanswered.retain(|event| match event {
            CbEvent::LayoutRecall { recall: LayoutRecall4::File { fh: recalled, .. }, .. } => recalled != fh,
            CbEvent::LayoutRecall { recall: LayoutRecall4::Fsid(_) | LayoutRecall4::All, .. } => !all_gone,
            _ => true,
        });
    }

    /// Forget every layout, after returning them all.
    pub fn release_all_layouts(&self) {
        let mut inner = self.lock();
        inner.layouts.clear();
        inner.unanswered.retain(|event| !matches!(event, CbEvent::LayoutRecall { .. }));
    }

    /// Record a pNFS device ID whose mapping the client caches.
    pub fn hold_device(&self, deviceid: DeviceId4) {
        let _new = self.lock().devices.insert(deviceid);
    }

    /// Forget a cached pNFS device ID.
    pub fn release_device(&self, deviceid: &DeviceId4) {
        let _was = self.lock().devices.remove(deviceid);
    }

    /// Whether `deviceid` is recorded as cached.
    #[must_use]
    pub fn holds_device(&self, deviceid: &DeviceId4) -> bool {
        self.lock().devices.contains(deviceid)
    }

    /// Check callbacks' referring calls against the requests outstanding
    /// in `session`, so that a callback that overtook the reply it refers
    /// to is put off until the client has caught up.
    ///
    /// A client that sends one request at a time on a connection is never
    /// behind and need not call this; one that sends several at once, as
    /// over [`onc_rpc_client::MuxTransport`], should.
    pub fn watch_session(&self, session: Arc<Nfs41Session>) {
        let mut inner = self.lock();
        inner.sessions.retain(|s| s.session_id() != session.session_id());
        inner.sessions.push(session);
    }

    /// Stop checking against a session, once it is destroyed or replaced.
    pub fn forget_session(&self, sessionid: &SessionId4) {
        self.lock().sessions.retain(|s| s.session_id() != sessionid);
    }

    fn push(&self, event: CbEvent) -> Nfs4Status {
        self.lock().events.push_back(event);
        Nfs4Status::Ok
    }

    /// Queue a recall, unless it repeats one accepted and not yet answered.
    fn push_recall(inner: &mut CbStateInner, event: CbEvent) -> Nfs4Status {
        if !inner.unanswered.contains(&event) {
            inner.unanswered.push(event.clone());
            inner.events.push_back(event);
        }
        Nfs4Status::Ok
    }
    fn check_delegation(inner: &CbStateInner, stateid: &Stateid4, fh: &[u8]) -> Result<(), Nfs4Status> {
        let Some(bound_fh) = inner.delegations.get(&stateid.other) else {
            return Err(Nfs4Status::BadStateid);
        };
        if let Some(expected_fh) = bound_fh
            && expected_fh.as_slice() != fh
        {
            return Err(Nfs4Status::BadHandle);
        }
        Ok(())
    }

    fn check_file_layout_recall(inner: &CbStateInner, layout_type: LayoutType4, iomode: LayoutIoMode4, fh: &[u8], offset: u64, length: u64, stateid: &Stateid4) -> Result<(), Nfs4Status> {
        if length == 0 {
            return Err(Nfs4Status::Inval);
        }
        if stateid.seqid == 0 {
            return Err(Nfs4Status::BadStateid);
        }
        let Some(segments) = inner.layouts.get(fh) else {
            return Err(Nfs4Status::NoMatchingLayout);
        };
        let mut saw_delay = false;
        for seg in segments {
            if !seg.matches_type_and_mode(layout_type, iomode) || !ranges_overlap(offset, length, seg.offset, seg.length) {
                continue;
            }
            let Some(held_sid) = seg.stateid else {
                return Ok(());
            };
            if held_sid.other != stateid.other {
                continue;
            }
            // RFC 8881 sec. 12.5.5.2.1.2: a recall whose seqid is more than
            // one ahead of the client's last observed layout stateid overtook
            // an in-flight LAYOUTGET reply.
            if Stateid4::cmp_seqid(stateid.seqid, Stateid4::next_seqid(held_sid.seqid)) == Ordering::Greater {
                saw_delay = true;
                continue;
            }
            return Ok(());
        }
        Err(if saw_delay { Nfs4Status::Delay } else { Nfs4Status::NoMatchingLayout })
    }
}

impl CbHandler for CbState {
    fn getattr(&self, fh: &[u8], attr_request: &AttrRequest) -> Result<Fattr4, Nfs4Status> {
        use crate::attr::{Attr4, FATTR4_CHANGE, FATTR4_SIZE, FATTR4_TIME_DELEG_ACCESS, FATTR4_TIME_DELEG_MODIFY};
        let attrs = self.lock().write_delegated.get(fh).copied().ok_or(Nfs4Status::BadHandle)?;
        // Only change, size (RFC 7530 sec. 18.1.4), and delegated timestamps
        // (RFC 9754 sec. 5) are the client's to report; anything else asked
        // for is left out.
        let mut out = Vec::new();
        if let Some(change) = attrs.change
            && attr_request.contains(FATTR4_CHANGE)
        {
            out.push(Attr4::Change(change));
        }
        if let Some(size) = attrs.size
            && attr_request.contains(FATTR4_SIZE)
        {
            out.push(Attr4::Size(size));
        }
        if let Some(atime) = attrs.time_deleg_access
            && attr_request.contains(FATTR4_TIME_DELEG_ACCESS)
        {
            out.push(Attr4::TimeDelegAccess(atime));
        }
        if let Some(mtime) = attrs.time_deleg_modify
            && attr_request.contains(FATTR4_TIME_DELEG_MODIFY)
        {
            out.push(Attr4::TimeDelegModify(mtime));
        }
        Fattr4::from_attrs(out).map_err(|_| Nfs4Status::ServerFault)
    }

    fn recall(&self, stateid: &Stateid4, truncate: bool, fh: &[u8]) -> Nfs4Status {
        let mut inner = self.lock();
        if let Err(status) = Self::check_delegation(&inner, stateid, fh) {
            return status;
        }
        Self::push_recall(&mut inner, CbEvent::Recall { stateid: *stateid, fh: fh.to_vec(), truncate })
    }

    fn layout_recall(&self, layout_type: LayoutType4, iomode: LayoutIoMode4, changed: bool, recall: &LayoutRecall4) -> Nfs4Status {
        if matches!(iomode, LayoutIoMode4::Unknown(_)) {
            return Nfs4Status::BadIoMode;
        }
        let mut inner = self.lock();
        let check = match recall {
            LayoutRecall4::File { fh, offset, length, stateid } => Self::check_file_layout_recall(&inner, layout_type, iomode, fh, *offset, *length, stateid),
            // Which file system a filehandle is on is not known here, so
            // any layout matching layout_type and iomode might match.
            LayoutRecall4::Fsid(_) | LayoutRecall4::All => {
                let any = inner.layouts.values().any(|segs| segs.iter().any(|s| s.matches_type_and_mode(layout_type, iomode)));
                if any { Ok(()) } else { Err(Nfs4Status::NoMatchingLayout) }
            },
        };
        if let Err(status) = check {
            return status;
        }
        Self::push_recall(&mut inner, CbEvent::LayoutRecall { layout_type, iomode, changed, recall: recall.clone() })
    }

    fn notify(&self, stateid: &Stateid4, fh: &[u8], changes: &[Notify4]) -> Nfs4Status {
        let mut inner = self.lock();
        if let Err(status) = Self::check_delegation(&inner, stateid, fh) {
            return status;
        }
        inner.events.push_back(CbEvent::Notify { stateid: *stateid, fh: fh.to_vec(), changes: changes.to_vec() });
        Nfs4Status::Ok
    }

    fn push_deleg(&self, fh: &[u8], delegation: &OpenDelegation4) -> Nfs4Status {
        if let Some(stateid) = delegation.stateid() {
            self.hold_delegation_for(&stateid, fh);
        }
        self.push(CbEvent::PushDeleg { fh: fh.to_vec(), delegation: delegation.clone() })
    }

    fn recall_any(&self, objects_to_keep: u32, type_mask: &[u32]) -> Nfs4Status {
        // RFC 8881 sec. 20.6.3: client MUST return NFS4ERR_INVAL if any
        // undefined bit is set in craa_type_mask.
        if crate::attr::bitmap_bits(type_mask).any(|bit| !is_valid_rca4_bit(bit)) {
            return Nfs4Status::Inval;
        }
        self.push(CbEvent::RecallAny { objects_to_keep, type_mask: type_mask.to_vec() })
    }

    fn recallable_obj_avail(&self, objects_to_keep: u32, type_mask: &[u32]) -> Nfs4Status {
        self.push(CbEvent::RecallableObjAvail { objects_to_keep, type_mask: type_mask.to_vec() })
    }

    fn recall_slot(&self, target_highest_slotid: u32) -> Nfs4Status {
        self.push(CbEvent::RecallSlot { target_highest_slotid })
    }

    fn wants_cancelled(&self, contended: bool, resourced: bool) -> Nfs4Status {
        self.push(CbEvent::WantsCancelled { contended, resourced })
    }

    fn notify_lock(&self, fh: &[u8], lock_owner: &LockOwner4) -> Nfs4Status {
        self.push(CbEvent::NotifyLock { fh: fh.to_vec(), lock_owner: lock_owner.clone() })
    }

    fn notify_deviceid(&self, changes: &[Notify4]) -> Nfs4Status {
        self.push(CbEvent::NotifyDeviceid { changes: changes.to_vec() })
    }

    fn offload(&self, fh: &[u8], stateid: &Stateid4, info: &OffloadInfo4) -> Nfs4Status {
        // Not checked against the copies the client knows it started. The
        // callback can overtake the COPY reply that names the copy (RFC 7862
        // sec. 16.1.3), a server need not say so in its referring calls,
        // and the result is sent once: refused here, it would be lost. The
        // client matches the event to its copy by stateid.
        self.push(CbEvent::Offload { fh: fh.to_vec(), stateid: *stateid, info: *info })
    }

    fn referring_calls_pending(&self, lists: &[ReferringCallList4]) -> bool {
        let inner = self.lock();
        lists.iter().any(|list| inner.sessions.iter().filter(|s| *s.session_id() == list.sessionid).any(|s| list.calls.iter().any(|call| s.awaits_reply(call.slotid, call.sequenceid))))
    }
}

// ---------------------------------------------------------------------------
// Dispatching CB_COMPOUND
// ---------------------------------------------------------------------------

/// One slot of a backchannel's reply cache.
#[derive(Debug, Default)]
struct BackSlot {
    /// Whether any request has ever been accepted on this slot. Distinguishes
    /// an unused slot from one whose `sequenceid` wrapped around `u32::MAX` to 0.
    initialized: bool,
    /// The sequence ID of the last request accepted on this slot.
    sequenceid: u32,
    /// True while a request on this slot is currently executing.
    in_progress: bool,
    /// The `CB_SEQUENCE` success result for the last request, used to build
    /// `NFS4ERR_RETRY_UNCACHED_REP` on op 2 when the reply was not cached
    /// (RFC 8881 sec. 2.10.6.1.3).
    last_sequence_ok: Option<CbResOp>,
    /// The encoded reply to it, when `cachethis` was true and it fit.
    cached_reply: Option<Vec<u8>>,
}

#[derive(Debug)]
struct BackChannel {
    slots: Vec<BackSlot>,
    /// Target highest slot advertised in `CB_SEQUENCE` replies.
    target_highest_slotid: u32,
    /// Minor version bound to this session, if configured (RFC 8178 sec. 8.1).
    minorversion: Option<u32>,
    /// Negotiated backchannel limits, if supplied.
    attrs: Option<ChannelAttrs4>,
}

/// Drops `in_progress` back to `false` if execution returns early or panics.
struct SlotInProgressGuard<'a> {
    sessions: &'a Mutex<HashMap<SessionId4, BackChannel>>,
    sessionid: SessionId4,
    slotid: u32,
    active: bool,
}

impl SlotInProgressGuard<'_> {
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for SlotInProgressGuard<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = sessions.get_mut(&self.sessionid).and_then(|s| s.slots.get_mut(self.slotid as usize)) {
            slot.in_progress = false;
        }
    }
}

fn decode_compound_header(input: &mut impl Read) -> onc_xdr::Result<(String, u32, u32)> {
    let mut d = Dec::new(input);
    let tag = d.string()?;
    let minorversion = d.u32()?;
    let callback_ident = d.u32()?;
    Ok((tag, minorversion, callback_ident))
}

fn decode_compound_ops(input: &mut impl Read) -> onc_xdr::Result<Vec<CbArgOp>> {
    let mut d = Dec::new(input);
    let count = d.u32()? as usize;
    let mut ops = onc_xdr::vec_with_capacity::<CbArgOp>(count);
    for _ in 0..count {
        let op = CbArgOp::decode(&mut d)?;
        let stop = matches!(op, CbArgOp::Illegal(_));
        ops.push(op);
        if stop {
            break;
        }
    }
    Ok(ops)
}

fn pack_cb_res(res: &CbCompoundRes) -> onc_xdr::Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(res.packed_size());
    let _n = res.pack(&mut bytes)?;
    Ok(bytes)
}

fn build_retry_uncached(tag: &str, minorversion: u32, seq_ok: CbResOp, ops: &[CbArgOp]) -> CbCompoundRes {
    let Some(second) = ops.get(1) else {
        return CbCompoundRes { status: Nfs4Status::Ok, tag: tag.to_owned(), results: vec![seq_ok] };
    };
    // RFC 8881 sec. 2.10.6.1.3: never return RETRY_UNCACHED_REP on an
    // illegal op or a misplaced CB_SEQUENCE.
    let second_res = if cb_min_minor_version(second.opnum()).is_none_or(|min| min > minorversion) {
        CbResOp::status(OP_CB_ILLEGAL, Nfs4Status::OpIllegal)
    } else if matches!(second, CbArgOp::Sequence { .. }) {
        CbResOp::status(OP_CB_SEQUENCE, Nfs4Status::SequencePos)
    } else {
        CbResOp::status(second.opnum(), Nfs4Status::RetryUncachedRep)
    };
    let status = second_res.status;
    CbCompoundRes { status, tag: tag.to_owned(), results: vec![seq_ok, second_res] }
}

/// How an RPC call to the callback program is answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CbRpcReply {
    /// Accepted: the encoded results.
    Success(Vec<u8>),
    /// The program number is not the one this client registered.
    ProgUnavail,
    /// The version is not 1.
    ProgMismatch {
        /// Lowest version supported.
        low: u32,
        /// Highest version supported.
        high: u32,
    },
    /// The procedure is neither `CB_NULL` nor `CB_COMPOUND`.
    ProcUnavail,
    /// The arguments did not decode.
    GarbageArgs,
    /// An NFSv4.0 callback named a `callback_ident` this client never
    /// registered: reject the call with `AUTH_BADCRED`, as a call from a
    /// server the client has no relationship with.
    BadCred,
}

/// Runs callbacks against a [`CbHandler`]: the client's end of the
/// callback program.
///
/// It keeps what the protocol requires a client to keep -- for each session
/// a backchannel slot table with the last reply on each slot, so a callback
/// the server sends twice is answered from the cache and not run twice --
/// and enforces the rules of `CB_COMPOUND`: the minor version must be one
/// the client speaks, `CB_SEQUENCE` must come first and only first from
/// NFSv4.1 on, and each operation must exist in the request's minor
/// version.
#[derive(Debug)]
pub struct CallbackDispatcher<H> {
    handler: H,
    program: u32,
    max_minorversion: u32,
    /// NFSv4.0 `callback_ident` values this client registered.
    idents: Mutex<HashSet<u32>>,
    sessions: Mutex<HashMap<SessionId4, BackChannel>>,
}

impl<H: CbHandler> CallbackDispatcher<H> {
    /// A dispatcher for callback program `program` (the number given to
    /// the server in SETCLIENTID or `CREATE_SESSION`), accepting minor
    /// versions 0 through 2.
    pub fn new(program: u32, handler: H) -> Self {
        Self { handler, program, max_minorversion: 2, idents: Mutex::new(HashSet::new()), sessions: Mutex::new(HashMap::new()) }
    }

    /// The handler.
    pub const fn handler(&self) -> &H {
        &self.handler
    }

    /// The callback program number.
    pub const fn program(&self) -> u32 {
        self.program
    }

    /// Accept NFSv4.0 callbacks carrying this `callback_ident`.
    pub fn add_callback_ident(&self, ident: u32) {
        let _new = self.idents.lock().unwrap_or_else(PoisonError::into_inner).insert(ident);
    }

    /// Stop accepting NFSv4.0 callbacks carrying `ident`.
    pub fn remove_callback_ident(&self, ident: u32) {
        let _was = self.idents.lock().unwrap_or_else(PoisonError::into_inner).remove(&ident);
    }

    /// Accept callbacks on a session, with `slots` backchannel slots (the
    /// `maxrequests` the session's backchannel was created with).
    pub fn add_session(&self, sessionid: SessionId4, slots: u32) {
        // A slot table is a few bytes per slot, but its size is the
        // server's choice; keep it bounded.
        let count = slots.clamp(1, 1024) as usize;
        let highest = u32::try_from(count - 1).unwrap_or(u32::MAX);
        let table = BackChannel { slots: std::iter::repeat_with(BackSlot::default).take(count).collect(), target_highest_slotid: highest, minorversion: None, attrs: None };
        let _old = self.sessions.lock().unwrap_or_else(PoisonError::into_inner).insert(sessionid, table);
    }

    /// Accept callbacks on a session bound to `minorversion` (RFC 8178
    /// sec. 8.1) and enforcing the negotiated `back_chan` limits
    /// (`maxrequests`, `maxoperations`, `maxresponsesize`,
    /// `maxresponsesize_cached`).
    pub fn add_session_with_attrs(&self, sessionid: SessionId4, minorversion: u32, back_chan: ChannelAttrs4) {
        let count = back_chan.maxrequests.clamp(1, 1024) as usize;
        let highest = u32::try_from(count - 1).unwrap_or(u32::MAX);
        let table = BackChannel { slots: std::iter::repeat_with(BackSlot::default).take(count).collect(), target_highest_slotid: highest, minorversion: Some(minorversion), attrs: Some(back_chan) };
        let _old = self.sessions.lock().unwrap_or_else(PoisonError::into_inner).insert(sessionid, table);
    }

    /// Adjust the `csr_target_highest_slotid` advertised in subsequent
    /// `CB_SEQUENCE` replies for `sessionid`.
    pub fn set_target_highest_slotid(&self, sessionid: &SessionId4, target: u32) {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(chan) = sessions.get_mut(sessionid) {
            let max = u32::try_from(chan.slots.len().saturating_sub(1)).unwrap_or(u32::MAX);
            chan.target_highest_slotid = target.min(max);
        }
    }

    /// Stop accepting callbacks on a session, once it is destroyed.
    pub fn remove_session(&self, sessionid: &SessionId4) {
        let _old = self.sessions.lock().unwrap_or_else(PoisonError::into_inner).remove(sessionid);
    }

    /// Answer one RPC call to the callback program.
    ///
    /// This is the whole server side of the backchannel: hand it the
    /// program, version, procedure and argument bytes of a call that
    /// arrived, and send back what it returns.
    pub fn handle_rpc(&self, program: u32, version: u32, procedure: u32, args: &[u8]) -> CbRpcReply {
        if program != self.program {
            return CbRpcReply::ProgUnavail;
        }
        if version != NFS_CB_VERSION {
            return CbRpcReply::ProgMismatch { low: NFS_CB_VERSION, high: NFS_CB_VERSION };
        }
        match procedure {
            CB_PROC_NULL => CbRpcReply::Success(Vec::new()),
            CB_PROC_COMPOUND => {
                // Decode header first so an unknown minorversion yields
                // NFS4ERR_MINOR_VERS_MISMATCH before attempting to decode
                // future operations (RFC 7530 sec. 17.2.4, RFC 8178 sec. 8.2).
                let mut slice = args;
                let Ok((tag, minorversion, callback_ident)) = decode_compound_header(&mut slice) else {
                    return CbRpcReply::GarbageArgs;
                };
                if minorversion > self.max_minorversion {
                    let mismatch = CbCompoundRes { status: Nfs4Status::MinorVersMismatch, tag, results: Vec::new() };
                    return pack_cb_res(&mismatch).map_or(CbRpcReply::GarbageArgs, CbRpcReply::Success);
                }
                let Ok(ops) = decode_compound_ops(&mut slice) else {
                    return CbRpcReply::GarbageArgs;
                };
                let compound = CbCompoundArgs { tag, minorversion, callback_ident, ops };
                if !self.knows_client(&compound) {
                    return CbRpcReply::BadCred;
                }
                match self.run(&compound) {
                    Ok(reply) => CbRpcReply::Success(reply),
                    // The reply could not be encoded: a length over 32 bits,
                    // which no handler here produces.
                    Err(_) => CbRpcReply::GarbageArgs,
                }
            },
            _ => CbRpcReply::ProcUnavail,
        }
    }

    /// Run an encoded `CB_COMPOUND` and return the encoded reply.
    ///
    /// # Errors
    ///
    /// Returns an error when the arguments are not well-formed XDR.
    pub fn handle_compound_bytes(&self, args: &[u8]) -> onc_xdr::Result<Vec<u8>> {
        let mut slice = args;
        let (tag, minorversion, callback_ident) = decode_compound_header(&mut slice)?;
        if minorversion > self.max_minorversion {
            let mismatch = CbCompoundRes { status: Nfs4Status::MinorVersMismatch, tag, results: Vec::new() };
            return pack_cb_res(&mismatch);
        }
        let ops = decode_compound_ops(&mut slice)?;
        let compound = CbCompoundArgs { tag, minorversion, callback_ident, ops };
        self.run(&compound)
    }

    /// Run a decoded `CB_COMPOUND` and return the decoded reply.
    ///
    /// Requests with `cachethis = true` populate the backchannel reply
    /// cache; retries of uncached requests return `NFS4_OK` for
    /// `CB_SEQUENCE` and `NFS4ERR_RETRY_UNCACHED_REP` on the second
    /// operation (RFC 8881 sec. 2.10.6.1.3).
    pub fn handle_compound(&self, args: &CbCompoundArgs) -> CbCompoundRes {
        match self.execute(args) {
            Executed::Fresh { res, .. } | Executed::Replayed { res: Some(res), .. } => res,
            Executed::Replayed { res: None, .. } => CbCompoundRes { status: Nfs4Status::ServerFault, tag: args.tag.clone(), results: Vec::new() },
        }
    }

    /// Whether an NFSv4.0 callback names a `callback_ident` this client
    /// registered. From NFSv4.1 on the session identifies the client, and
    /// a dispatcher with no identifiers registered accepts any.
    fn knows_client(&self, args: &CbCompoundArgs) -> bool {
        if args.minorversion != 0 {
            return true;
        }
        let idents = self.idents.lock().unwrap_or_else(PoisonError::into_inner);
        idents.is_empty() || idents.contains(&args.callback_ident)
    }

    fn run(&self, args: &CbCompoundArgs) -> onc_xdr::Result<Vec<u8>> {
        match self.execute(args) {
            Executed::Replayed { bytes, .. } => Ok(bytes),
            Executed::Fresh { res, packed } => match packed {
                Some(bytes) => Ok(bytes),
                None => pack_cb_res(&res),
            },
        }
    }

    fn execute(&self, args: &CbCompoundArgs) -> Executed {
        let fail = |opnum: Option<u32>, status: Nfs4Status| Executed::Fresh { res: CbCompoundRes { status, tag: args.tag.clone(), results: opnum.map(|op| CbResOp::status(op, status)).into_iter().collect() }, packed: None };

        // RFC 7530 sec. 17.2.4: an unsupported minor version fails the
        // whole compound, with no results.
        if args.minorversion > self.max_minorversion {
            return fail(None, Nfs4Status::MinorVersMismatch);
        }

        if args.minorversion == 0 {
            if !self.knows_client(args) {
                return fail(None, Nfs4Status::Inval);
            }
            let (status, results) = self.run_ops(&args.ops, 0, Vec::with_capacity(args.ops.len()));
            return Executed::Fresh { res: CbCompoundRes { status, tag: args.tag.clone(), results }, packed: None };
        }

        self.execute_sessioned(args)
    }

    fn execute_sessioned(&self, args: &CbCompoundArgs) -> Executed {
        let fail = |opnum: Option<u32>, status: Nfs4Status| Executed::Fresh { res: CbCompoundRes { status, tag: args.tag.clone(), results: opnum.map(|op| CbResOp::status(op, status)).into_iter().collect() }, packed: None };

        // RFC 8881 sec. 20.9.3: CB_SEQUENCE first, and only first.
        let Some((first, others)) = args.ops.split_first() else {
            return Executed::Fresh { res: CbCompoundRes { status: Nfs4Status::Ok, tag: args.tag.clone(), results: Vec::new() }, packed: None };
        };
        let CbArgOp::Sequence { sessionid, sequenceid, slotid, highest_slotid, cachethis, referring_call_lists } = first else {
            if cb_min_minor_version(first.opnum()).is_none_or(|min| min > args.minorversion) {
                return fail(Some(OP_CB_ILLEGAL), Nfs4Status::OpIllegal);
            }
            return fail(Some(first.opnum()), Nfs4Status::OpNotInSession);
        };

        let reserved = match self.reserve_slot(sessionid, args.minorversion, *sequenceid, *slotid, *highest_slotid) {
            SlotCheck::Replay(bytes) => {
                let res = CbCompoundRes::unpack_cached(&bytes);
                return Executed::Replayed { bytes, res };
            },
            SlotCheck::RetryUncached(seq_ok) => {
                let res = build_retry_uncached(&args.tag, args.minorversion, seq_ok, &args.ops);
                return Executed::Fresh { res, packed: None };
            },
            SlotCheck::Reject(status) => return fail(Some(OP_CB_SEQUENCE), status),
            SlotCheck::Reserved(info) => info,
        };
        let mut guard = SlotInProgressGuard { sessions: &self.sessions, sessionid: *sessionid, slotid: *slotid, active: true };

        if reserved.maxoperations.is_some_and(|max| max > 0 && args.ops.len() > max as usize) {
            return fail(Some(OP_CB_SEQUENCE), Nfs4Status::TooManyOps);
        }
        if self.handler.referring_calls_pending(referring_call_lists) {
            // The slot was not consumed: the server retries with the same
            // sequence ID.
            return fail(Some(OP_CB_SEQUENCE), Nfs4Status::Delay);
        }

        let highest = reserved.table_size.saturating_sub(1);
        let seq_ok = CbResOp { opnum: OP_CB_SEQUENCE, status: Nfs4Status::Ok, data: CbResData::Sequence { sessionid: *sessionid, sequenceid: *sequenceid, slotid: *slotid, highest_slotid: highest, target_highest_slotid: reserved.target_highest_slotid } };
        self.commit_slot(sessionid, *slotid, *sequenceid, seq_ok.clone());

        let mut initial = Vec::with_capacity(args.ops.len());
        initial.push(seq_ok);
        let (status, results) = self.run_ops(others, args.minorversion, initial);
        let mut res = CbCompoundRes { status, tag: args.tag.clone(), results };
        let (packed, cache_bytes) = Self::apply_size_limits(&mut res, *cachethis, reserved.maxresponsesize, reserved.maxresponsesize_cached);
        self.finish_slot(sessionid, *slotid, cache_bytes);
        guard.disarm();
        Executed::Fresh { res, packed }
    }

    /// Enforce `maxresponsesize` and `maxresponsesize_cached` and decide what
    /// to keep in the reply cache (RFC 8881 sec. 2.10.6.1.3 & 15.1.1.3-4).
    ///
    /// Returns `(wire_bytes, cached_reply)`. Even when `cachethis` is false,
    /// caching a reply that fits is permitted by RFC 8881 sec. 2.10.6.1.3;
    /// when `cachethis` is false and the reply exceeds `maxresponsesize_cached`,
    /// it is sent uncached so a retry yields `CB_SEQUENCE(OK)` +
    /// `op2(NFS4ERR_RETRY_UNCACHED_REP)`.
    fn apply_size_limits(res: &mut CbCompoundRes, cachethis: bool, max_rep: Option<u32>, max_cached: Option<u32>) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        let Ok(bytes) = pack_cb_res(res) else {
            return (None, None);
        };
        if max_rep.is_some_and(|max| max > 0 && bytes.len() > max as usize) {
            if let Some(last) = res.results.last_mut() {
                last.status = Nfs4Status::RepTooBig;
                last.data = CbResData::None;
            }
            res.status = Nfs4Status::RepTooBig;
            let err_bytes = pack_cb_res(res).ok();
            let cache = if cachethis { err_bytes.clone() } else { None };
            return (err_bytes, cache);
        }
        let exceeds_cache = max_cached.is_some_and(|max| max > 0 && bytes.len() > max as usize);
        if exceeds_cache {
            if cachethis {
                if let Some(last) = res.results.last_mut() {
                    last.status = Nfs4Status::RepTooBigToCache;
                    last.data = CbResData::None;
                }
                res.status = Nfs4Status::RepTooBigToCache;
                let err_bytes = pack_cb_res(res).ok();
                return (err_bytes.clone(), err_bytes);
            }
            return (Some(bytes), None);
        }
        (Some(bytes.clone()), Some(bytes))
    }

    fn run_ops(&self, ops: &[CbArgOp], minorversion: u32, mut results: Vec<CbResOp>) -> (Nfs4Status, Vec<CbResOp>) {
        let mut status = Nfs4Status::Ok;
        for op in ops {
            let res = self.run_op(op, minorversion);
            status = res.status;
            results.push(res);
            if status != Nfs4Status::Ok {
                break;
            }
        }
        (status, results)
    }

    fn reserve_slot(&self, sessionid: &SessionId4, minorversion: u32, sequenceid: u32, slotid: u32, highest_slotid: u32) -> SlotCheck {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(chan) = sessions.get_mut(sessionid) else {
            return SlotCheck::Reject(Nfs4Status::BadSession);
        };
        if chan.minorversion.is_some_and(|bound| bound != minorversion) {
            return SlotCheck::Reject(Nfs4Status::BadSession);
        }
        let table_size = u32::try_from(chan.slots.len()).unwrap_or(u32::MAX);
        let target_highest_slotid = chan.target_highest_slotid;
        let attrs = chan.attrs;
        let Some(slot) = chan.slots.get_mut(slotid as usize) else {
            return SlotCheck::Reject(Nfs4Status::BadSlot);
        };
        if highest_slotid >= table_size {
            return SlotCheck::Reject(Nfs4Status::BadHighSlot);
        }
        // RFC 8881 sec. 2.10.6.2: a concurrent request on a slot already in
        // flight is answered with NFS4ERR_DELAY without altering the slot.
        if slot.in_progress {
            return SlotCheck::Reject(Nfs4Status::Delay);
        }
        // RFC 8881 sec. 20.9.3: the same sequence ID on an initialized slot
        // is a retry; one more (or 1 on an unused slot) is a new request.
        if slot.initialized && sequenceid == slot.sequenceid {
            if let Some(bytes) = &slot.cached_reply {
                return SlotCheck::Replay(bytes.clone());
            }
            if let Some(seq_ok) = &slot.last_sequence_ok {
                return SlotCheck::RetryUncached(seq_ok.clone());
            }
            return SlotCheck::Reject(Nfs4Status::SeqMisordered);
        }
        let expected_next = if slot.initialized { slot.sequenceid.wrapping_add(1) } else { 1 };
        if sequenceid == expected_next {
            slot.in_progress = true;
            return SlotCheck::Reserved(ReservedSlot { table_size, target_highest_slotid, maxoperations: attrs.map(|a| a.maxoperations), maxresponsesize: attrs.map(|a| a.maxresponsesize), maxresponsesize_cached: attrs.map(|a| a.maxresponsesize_cached) });
        }
        SlotCheck::Reject(Nfs4Status::SeqMisordered)
    }

    fn commit_slot(&self, sessionid: &SessionId4, slotid: u32, sequenceid: u32, seq_ok: CbResOp) {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = sessions.get_mut(sessionid).and_then(|s| s.slots.get_mut(slotid as usize)) {
            slot.initialized = true;
            slot.sequenceid = sequenceid;
            slot.last_sequence_ok = Some(seq_ok);
            slot.cached_reply = None;
        }
    }

    fn finish_slot(&self, sessionid: &SessionId4, slotid: u32, cached_reply: Option<Vec<u8>>) {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = sessions.get_mut(sessionid).and_then(|s| s.slots.get_mut(slotid as usize)) {
            slot.cached_reply = cached_reply;
            slot.in_progress = false;
        }
    }

    fn run_op(&self, op: &CbArgOp, minorversion: u32) -> CbResOp {
        let opnum = op.opnum();
        // An operation from a later minor version does not exist in this
        // one (RFC 8178 sec. 4.4.3).
        if cb_min_minor_version(opnum).is_none_or(|min| min > minorversion) {
            return CbResOp::status(OP_CB_ILLEGAL, Nfs4Status::OpIllegal);
        }
        let h = &self.handler;
        let status = match op {
            CbArgOp::Getattr { fh, attr_request } => {
                return match h.getattr(fh, attr_request) {
                    Ok(attrs) => CbResOp { opnum, status: Nfs4Status::Ok, data: CbResData::Getattr(attrs) },
                    Err(status) => CbResOp::status(opnum, status),
                };
            },
            CbArgOp::Recall { stateid, truncate, fh } => h.recall(stateid, *truncate, fh),
            CbArgOp::LayoutRecall { layout_type, iomode, changed, recall } => h.layout_recall(*layout_type, *iomode, *changed, recall),
            CbArgOp::Notify { stateid, fh, changes } => h.notify(stateid, fh, changes),
            CbArgOp::PushDeleg { fh, delegation } => h.push_deleg(fh, delegation),
            CbArgOp::RecallAny { objects_to_keep, type_mask } => h.recall_any(*objects_to_keep, type_mask),
            CbArgOp::RecallableObjAvail { objects_to_keep, type_mask } => h.recallable_obj_avail(*objects_to_keep, type_mask),
            CbArgOp::RecallSlot { target_highest_slotid } => h.recall_slot(*target_highest_slotid),
            // Reached only when CB_SEQUENCE is not the first operation.
            CbArgOp::Sequence { .. } => Nfs4Status::SequencePos,
            CbArgOp::WantsCancelled { contended_wants_cancelled, resourced_wants_cancelled } => h.wants_cancelled(*contended_wants_cancelled, *resourced_wants_cancelled),
            CbArgOp::NotifyLock { fh, lock_owner } => h.notify_lock(fh, lock_owner),
            CbArgOp::NotifyDeviceid { changes } => h.notify_deviceid(changes),
            CbArgOp::Offload { fh, stateid, info } => h.offload(fh, stateid, info),
            CbArgOp::Illegal(_) => return CbResOp::status(OP_CB_ILLEGAL, Nfs4Status::OpIllegal),
        };
        CbResOp::status(opnum, status)
    }
}

struct ReservedSlot {
    table_size: u32,
    target_highest_slotid: u32,
    maxoperations: Option<u32>,
    maxresponsesize: Option<u32>,
    maxresponsesize_cached: Option<u32>,
}

enum SlotCheck {
    Reserved(ReservedSlot),
    Replay(Vec<u8>),
    RetryUncached(CbResOp),
    Reject(Nfs4Status),
}

enum Executed {
    /// A request that ran now. `packed` is its encoded wire bytes when
    /// already serialized.
    Fresh { res: CbCompoundRes, packed: Option<Vec<u8>> },
    /// A retry, answered with the bytes cached the first time.
    Replayed { bytes: Vec<u8>, res: Option<CbCompoundRes> },
}

impl CbCompoundRes {
    /// Decode a cached reply far enough to hand it back as a value: the
    /// status, the tag, and each result's operation and status. Bodies are
    /// not recovered; the cached bytes are what a replay sends.
    fn unpack_cached(bytes: &[u8]) -> Option<Self> {
        let mut input = bytes;
        let mut d = Dec::new(&mut input);
        let status = Nfs4Status::from_u32(d.u32().ok()?);
        let tag = d.string().ok()?;
        let count = d.u32().ok()?;
        let mut results = Vec::new();
        for _ in 0..count {
            let opnum = d.u32().ok()?;
            let op_status = Nfs4Status::from_u32(d.u32().ok()?);
            let data = if op_status == Nfs4Status::Ok {
                match opnum {
                    OP_CB_SEQUENCE => CbResData::Sequence { sessionid: d.fixed().ok()?, sequenceid: d.u32().ok()?, slotid: d.u32().ok()?, highest_slotid: d.u32().ok()?, target_highest_slotid: d.u32().ok()? },
                    OP_CB_GETATTR => CbResData::Getattr(d.get().ok()?),
                    _ => CbResData::None,
                }
            } else {
                CbResData::None
            };
            results.push(CbResOp { opnum, status: op_status, data });
        }
        Some(Self { status, tag, results })
    }
}

/// The dispatcher answers the callback program on a transport: hand it to
/// [`MuxTransport::with_callbacks`](onc_rpc_client::MuxTransport::with_callbacks)
/// or [`DirectTransport::set_callback_service`](onc_rpc_client::DirectTransport::set_callback_service)
/// and the server's calls on the client's own connection are run against
/// the handler.
impl<H: CbHandler> onc_rpc_client::CallbackService for CallbackDispatcher<H> {
    fn call(&self, call: &onc_rpc_client::IncomingCall<'_>) -> onc_rpc_client::CallbackReply {
        use onc_rpc_client::CallbackReply;
        match self.handle_rpc(call.prog, call.vers, call.procedure, call.args) {
            CbRpcReply::Success(results) => CallbackReply::Success(results),
            CbRpcReply::ProgUnavail => CallbackReply::ProgUnavail,
            CbRpcReply::ProgMismatch { low, high } => CallbackReply::ProgMismatch { low, high },
            CbRpcReply::ProcUnavail => CallbackReply::ProcUnavail,
            CbRpcReply::GarbageArgs => CallbackReply::GarbageArgs,
            CbRpcReply::BadCred => CallbackReply::AuthError(onc_rpc_client::rpc::auth_stat::AUTH_BADCRED),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SESSION: SessionId4 = [0xAB; 16];

    fn dispatcher() -> CallbackDispatcher<CbState> {
        let d = CallbackDispatcher::new(NFS4_CALLBACK_PROGRAM, CbState::new());
        d.add_session(SESSION, 2);
        d
    }

    fn seq(sequenceid: u32, slotid: u32) -> CbArgOp {
        CbArgOp::Sequence { sessionid: SESSION, sequenceid, slotid, highest_slotid: 0, cachethis: true, referring_call_lists: vec![] }
    }

    fn compound(ops: Vec<CbArgOp>) -> CbCompoundArgs {
        CbCompoundArgs { tag: "cb".to_owned(), minorversion: 1, callback_ident: 0, ops }
    }

    fn sid(n: u8) -> Stateid4 {
        Stateid4 { seqid: 1, other: [n; 12] }
    }

    #[test]
    fn a_recall_of_a_held_delegation_is_accepted_and_queued() {
        let d = dispatcher();
        d.handler().hold_delegation(&sid(7));
        let res = d.handle_compound(&compound(vec![seq(1, 0), CbArgOp::Recall { stateid: sid(7), truncate: false, fh: vec![1, 2] }]));
        assert_eq!(res.status, Nfs4Status::Ok);
        assert_eq!(res.results.len(), 2);
        assert_eq!(d.handler().next_event(), Some(CbEvent::Recall { stateid: sid(7), fh: vec![1, 2], truncate: false }));
        assert_eq!(d.handler().next_event(), None);
    }

    #[test]
    fn a_recall_of_something_not_held_is_refused() {
        let d = dispatcher();
        let res = d.handle_compound(&compound(vec![seq(1, 0), CbArgOp::Recall { stateid: sid(9), truncate: false, fh: vec![1] }]));
        assert_eq!(res.status, Nfs4Status::BadStateid);
        assert_eq!(d.handler().pending(), 0);

        let res = d.handle_compound(&compound(vec![seq(2, 0), CbArgOp::LayoutRecall { layout_type: LayoutType4::NfsV41Files, iomode: LayoutIoMode4::Any, changed: false, recall: LayoutRecall4::All }]));
        assert_eq!(res.status, Nfs4Status::NoMatchingLayout);

        d.handler().hold_layout(&[5]);
        let res = d.handle_compound(&compound(vec![seq(3, 0), CbArgOp::LayoutRecall { layout_type: LayoutType4::NfsV41Files, iomode: LayoutIoMode4::Any, changed: false, recall: LayoutRecall4::File { fh: vec![5], offset: 0, length: u64::MAX, stateid: sid(1) } }]));
        assert_eq!(res.status, Nfs4Status::Ok);
        assert_eq!(d.handler().pending(), 1);
    }

    /// A server may repeat a recall until it is answered, as the Linux
    /// server does with layouts: the repeat is accepted, not queued again.
    #[test]
    fn a_repeated_recall_is_queued_once() {
        let d = dispatcher();
        let whole = |seqid| LayoutRecall4::File { fh: vec![5], offset: 0, length: u64::MAX, stateid: Stateid4 { seqid, other: [5; 12] } };
        let layout_recall = |recall: LayoutRecall4| CbArgOp::LayoutRecall { layout_type: LayoutType4::FlexFiles, iomode: LayoutIoMode4::Any, changed: true, recall };
        d.handler().hold_layout(&[5]);
        d.handler().hold_layout(&[6]);
        for sequenceid in 1..=4 {
            assert_eq!(d.handle_compound(&compound(vec![seq(sequenceid, 0), layout_recall(whole(2))])).status, Nfs4Status::Ok);
        }
        assert_eq!(d.handler().pending(), 1, "four sendings of one recall");
        // A later recall of the same file is another recall.
        assert_eq!(d.handle_compound(&compound(vec![seq(5, 0), layout_recall(whole(3))])).status, Nfs4Status::Ok);
        assert_eq!(d.handler().pending(), 2);
        // Taking the event off the queue does not make a repeat new again.
        let _first = d.handler().next_event();
        assert_eq!(d.handle_compound(&compound(vec![seq(6, 0), layout_recall(whole(2))])).status, Nfs4Status::Ok);
        assert_eq!(d.handler().pending(), 1);
        // Once the layout is back, a repeat is told so; the other file's
        // layout is still there to recall.
        d.handler().release_layout(&[5]);
        assert_eq!(d.handle_compound(&compound(vec![seq(7, 0), layout_recall(whole(2))])).status, Nfs4Status::NoMatchingLayout);
        assert_eq!(d.handle_compound(&compound(vec![seq(8, 0), layout_recall(LayoutRecall4::All)])).status, Nfs4Status::Ok);
        assert_eq!(d.handle_compound(&compound(vec![seq(9, 0), layout_recall(LayoutRecall4::All)])).status, Nfs4Status::Ok);
        assert_eq!(d.handler().pending(), 2, "the second recall of the first file, and one recall of everything");
        d.handler().release_all_layouts();
        assert_eq!(d.handle_compound(&compound(vec![seq(10, 0), layout_recall(LayoutRecall4::All)])).status, Nfs4Status::NoMatchingLayout);

        // The same for a delegation.
        let recall = || CbArgOp::Recall { stateid: sid(7), truncate: false, fh: vec![1, 2] };
        d.handler().hold_delegation(&sid(7));
        let _drained = d.handler().drain_events();
        for sequenceid in 11..=13 {
            assert_eq!(d.handle_compound(&compound(vec![seq(sequenceid, 0), recall()])).status, Nfs4Status::Ok);
        }
        assert_eq!(d.handler().pending(), 1);
        d.handler().release_delegation(&sid(7));
        assert_eq!(d.handle_compound(&compound(vec![seq(14, 0), recall()])).status, Nfs4Status::BadStateid);
    }

    /// RFC 8881 sec. 20.9.3: the same sequence ID is a retry and gets the
    /// cached reply; the callback must not run twice.
    #[test]
    fn a_retried_callback_is_answered_from_the_cache() {
        let d = dispatcher();
        d.handler().hold_delegation(&sid(7));
        let args = compound(vec![seq(1, 0), CbArgOp::Recall { stateid: sid(7), truncate: true, fh: vec![1] }]);
        let mut wire = Vec::new();
        // Encode the request by hand: the crate only decodes these.
        wire.extend_from_slice(&[0, 0, 0, 2, b'c', b'b', 0, 0]); // tag
        wire.extend_from_slice(&1u32.to_be_bytes()); // minorversion
        wire.extend_from_slice(&0u32.to_be_bytes()); // callback_ident
        wire.extend_from_slice(&2u32.to_be_bytes()); // two ops
        wire.extend_from_slice(&OP_CB_SEQUENCE.to_be_bytes());
        wire.extend_from_slice(&SESSION);
        for v in [1u32, 0, 0, 1, 0] {
            wire.extend_from_slice(&v.to_be_bytes()); // seqid, slot, highest, cachethis, no referring calls
        }
        wire.extend_from_slice(&OP_CB_RECALL.to_be_bytes());
        wire.extend_from_slice(&1u32.to_be_bytes());
        wire.extend_from_slice(&[7; 12]);
        wire.extend_from_slice(&1u32.to_be_bytes()); // truncate
        wire.extend_from_slice(&[0, 0, 0, 1, 1, 0, 0, 0]); // fh
        assert_eq!(CbCompoundArgs::unpack(&mut &wire[..]).unwrap().0, args);

        let first = d.handle_compound_bytes(&wire).unwrap();
        assert_eq!(d.handler().pending(), 1);
        let second = d.handle_compound_bytes(&wire).unwrap();
        assert_eq!(second, first, "a retry returns the cached reply byte for byte");
        assert_eq!(d.handler().pending(), 1, "and does not run the callback again");
    }

    #[test]
    fn sequence_ids_are_checked_per_slot() {
        let d = dispatcher();
        // Skipping ahead.
        assert_eq!(d.handle_compound(&compound(vec![seq(2, 0)])).status, Nfs4Status::SeqMisordered);
        // The first request on each slot is sequence 1.
        assert_eq!(d.handle_compound(&compound(vec![seq(1, 0)])).status, Nfs4Status::Ok);
        assert_eq!(d.handle_compound(&compound(vec![seq(1, 1)])).status, Nfs4Status::Ok);
        assert_eq!(d.handle_compound(&compound(vec![seq(2, 0)])).status, Nfs4Status::Ok);
        // Going backwards.
        assert_eq!(d.handle_compound(&compound(vec![seq(1, 0)])).status, Nfs4Status::SeqMisordered);
        // A slot beyond the table, and a session never created.
        assert_eq!(d.handle_compound(&compound(vec![seq(1, 2)])).status, Nfs4Status::BadSlot);
        let mut other = compound(vec![seq(1, 0)]);
        if let CbArgOp::Sequence { sessionid, .. } = &mut other.ops[0] {
            *sessionid = [1; 16];
        }
        assert_eq!(d.handle_compound(&other).status, Nfs4Status::BadSession);
    }

    #[test]
    fn a_rejected_sequence_leaves_the_slot_alone() {
        let d = dispatcher();
        assert_eq!(d.handle_compound(&compound(vec![seq(5, 0)])).status, Nfs4Status::SeqMisordered);
        // Sequence 1 is still the next one expected.
        assert_eq!(d.handle_compound(&compound(vec![seq(1, 0)])).status, Nfs4Status::Ok);
    }

    #[test]
    fn cb_sequence_must_come_first_and_only_first() {
        let d = dispatcher();
        let res = d.handle_compound(&compound(vec![CbArgOp::RecallSlot { target_highest_slotid: 1 }]));
        assert_eq!(res.status, Nfs4Status::OpNotInSession);
        assert_eq!(res.results.len(), 1);

        let res = d.handle_compound(&compound(vec![seq(1, 0), seq(2, 0)]));
        assert_eq!(res.status, Nfs4Status::SequencePos);
        assert_eq!(res.results.len(), 2);
    }

    #[test]
    fn operations_are_limited_to_their_minor_version() {
        let d = dispatcher();
        let offload = CbArgOp::Offload { fh: vec![1], stateid: sid(3), info: OffloadInfo4::Failed { status: Nfs4Status::Io, bytes_copied: 10 } };
        // CB_OFFLOAD is an NFSv4.2 operation: in a 4.1 compound it is illegal.
        let res = d.handle_compound(&compound(vec![seq(1, 0), offload.clone()]));
        assert_eq!(res.status, Nfs4Status::OpIllegal);
        assert_eq!(res.results[1].opnum, OP_CB_ILLEGAL);
        // In a 4.2 compound it runs.
        let mut v42 = compound(vec![seq(2, 0), offload]);
        v42.minorversion = 2;
        assert_eq!(d.handle_compound(&v42).status, Nfs4Status::Ok);
        // A minor version this client does not speak.
        let mut v43 = compound(vec![seq(3, 0)]);
        v43.minorversion = 3;
        let res = d.handle_compound(&v43);
        assert_eq!(res.status, Nfs4Status::MinorVersMismatch);
        assert_eq!(res.results, []);
    }

    #[test]
    fn nfsv40_callbacks_are_matched_by_callback_ident() {
        let d = dispatcher();
        d.add_callback_ident(42);
        d.handler().hold_delegation(&sid(7));
        let recall = CbArgOp::Recall { stateid: sid(7), truncate: false, fh: vec![1] };
        let res = d.handle_compound(&CbCompoundArgs { tag: String::new(), minorversion: 0, callback_ident: 42, ops: vec![recall.clone()] });
        assert_eq!(res.status, Nfs4Status::Ok);
        let res = d.handle_compound(&CbCompoundArgs { tag: String::new(), minorversion: 0, callback_ident: 43, ops: vec![recall] });
        assert_eq!(res.status, Nfs4Status::Inval);
        assert_eq!(res.results, []);
        // At the RPC level the same call is refused as a bad credential:
        // tag "", minorversion 0, callback_ident 43, no operations.
        let wire = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 43, 0, 0, 0, 0];
        assert_eq!(d.handle_rpc(NFS4_CALLBACK_PROGRAM, 1, CB_PROC_COMPOUND, &wire), CbRpcReply::BadCred);
    }

    #[test]
    fn cb_getattr_reports_only_what_the_client_knows() {
        use crate::attr::{Attr4, FATTR4_CHANGE, FATTR4_MODE, FATTR4_SIZE};
        let d = dispatcher();
        let getattr = |fh: &[u8]| CbArgOp::Getattr { fh: fh.to_vec(), attr_request: AttrRequest::of(&[FATTR4_CHANGE, FATTR4_SIZE, FATTR4_MODE]) };
        assert_eq!(d.handle_compound(&compound(vec![seq(1, 0), getattr(&[1])])).status, Nfs4Status::BadHandle);

        d.handler().set_delegated_attrs(&[1], DelegatedAttrs::write(4096, 77));
        let res = d.handle_compound(&compound(vec![seq(2, 0), getattr(&[1])]));
        assert_eq!(res.status, Nfs4Status::Ok);
        let CbResData::Getattr(attrs) = &res.results[1].data else { panic!("{:?}", res.results[1]) };
        assert_eq!(attrs.attrs().unwrap(), [Attr4::Change(77), Attr4::Size(4096)]);
    }

    #[test]
    fn an_unknown_operation_ends_the_compound_with_cb_illegal() {
        let d = dispatcher();
        // tag "", minorversion 1, ident 0, 3 ops: CB_SEQUENCE, op 99 (with
        // bytes after it that cannot be interpreted), CB_RECALL_SLOT.
        let mut wire = vec![0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 3];
        wire.extend_from_slice(&OP_CB_SEQUENCE.to_be_bytes());
        wire.extend_from_slice(&SESSION);
        for v in [1u32, 0, 0, 0, 0] {
            wire.extend_from_slice(&v.to_be_bytes());
        }
        wire.extend_from_slice(&99u32.to_be_bytes());
        wire.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let (args, _) = CbCompoundArgs::unpack(&mut &wire[..]).unwrap();
        assert_eq!(args.ops.len(), 2);
        assert_eq!(args.ops[1], CbArgOp::Illegal(99));
        let res = d.handle_compound(&args);
        assert_eq!(res.status, Nfs4Status::OpIllegal);
        assert_eq!((res.results[1].opnum, res.results[1].status), (OP_CB_ILLEGAL, Nfs4Status::OpIllegal));
    }

    #[test]
    fn rpc_level_answers() {
        let d = dispatcher();
        assert_eq!(d.handle_rpc(NFS4_CALLBACK_PROGRAM, 1, CB_PROC_NULL, &[]), CbRpcReply::Success(vec![]));
        assert_eq!(d.handle_rpc(NFS4_CALLBACK_PROGRAM + 1, 1, CB_PROC_NULL, &[]), CbRpcReply::ProgUnavail);
        assert_eq!(d.handle_rpc(NFS4_CALLBACK_PROGRAM, 2, CB_PROC_NULL, &[]), CbRpcReply::ProgMismatch { low: 1, high: 1 });
        assert_eq!(d.handle_rpc(NFS4_CALLBACK_PROGRAM, 1, 2, &[]), CbRpcReply::ProcUnavail);
        assert_eq!(d.handle_rpc(NFS4_CALLBACK_PROGRAM, 1, CB_PROC_COMPOUND, &[1, 2, 3]), CbRpcReply::GarbageArgs);
    }

    #[test]
    fn a_callback_that_overtook_its_request_is_delayed() {
        struct Behind;
        impl CbHandler for Behind {
            fn referring_calls_pending(&self, lists: &[ReferringCallList4]) -> bool {
                !lists.is_empty()
            }
        }
        let d = CallbackDispatcher::new(NFS4_CALLBACK_PROGRAM, Behind);
        d.add_session(SESSION, 1);
        let with_refs = CbArgOp::Sequence { sessionid: SESSION, sequenceid: 1, slotid: 0, highest_slotid: 0, cachethis: false, referring_call_lists: vec![ReferringCallList4 { sessionid: SESSION, calls: vec![ReferringCall4 { sequenceid: 9, slotid: 0 }] }] };
        assert_eq!(d.handle_compound(&compound(vec![with_refs])).status, Nfs4Status::Delay);
        // The slot was not consumed: sequence 1 is still new.
        assert_eq!(d.handle_compound(&compound(vec![seq(1, 0)])).status, Nfs4Status::Ok);
    }

    #[test]
    fn a_callback_about_a_request_in_flight_waits_for_its_reply() {
        use crate::res::{CompoundRes, ResOp, ResOpData};
        use crate::wire_v41::ChannelAttrs4;

        let chan = ChannelAttrs4 { headerpadsize: 0, maxrequestsize: 1 << 20, maxresponsesize: 1 << 20, maxresponsesize_cached: 4096, maxoperations: 8, maxrequests: 4, rdma_ird: None };
        let session = Arc::new(Nfs41Session::new(7, SESSION, 0, chan, chan));
        let d = dispatcher();
        d.handler().watch_session(Arc::clone(&session));

        // A COPY, say, goes out on slot 0 with sequence 1; its result
        // arrives by callback before its reply does.
        let slot = session.try_allocate_slot().expect("a free slot");
        let refers = |sequenceid| CbArgOp::Sequence { sessionid: SESSION, sequenceid, slotid: 0, highest_slotid: 0, cachethis: false, referring_call_lists: vec![ReferringCallList4 { sessionid: SESSION, calls: vec![ReferringCall4 { sequenceid: 1, slotid: 0 }] }] };
        let offload = CbArgOp::Offload { fh: vec![1], stateid: sid(3), info: OffloadInfo4::Failed { status: Nfs4Status::Io, bytes_copied: 10 } };
        let mut early = compound(vec![refers(1), offload]);
        early.minorversion = 2;
        assert_eq!(d.handle_compound(&early).status, Nfs4Status::Delay);
        assert_eq!(d.handler().pending(), 0);

        // The reply arrives; the server's retry of the callback now runs.
        let sequence = ResOp { op_code: crate::ops::OP_SEQUENCE, status: 0, data: ResOpData::Sequence { sessionid: SESSION, sequenceid: 1, slotid: 0, highest_slotid: 0, target_highest_slotid: 3, status_flags: 0 } };
        let _outcome = session.complete(slot, &CompoundRes { status: 0, tag: String::new(), results: vec![sequence] });
        assert_eq!(d.handle_compound(&early).status, Nfs4Status::Ok);
        assert!(matches!(d.handler().next_event(), Some(CbEvent::Offload { .. })));

        // A session the handler no longer watches is not consulted.
        d.handler().forget_session(&SESSION);
        let again = session.try_allocate_slot().expect("a free slot");
        let mut later = compound(vec![refers(2), CbArgOp::Offload { fh: vec![1], stateid: sid(4), info: OffloadInfo4::Failed { status: Nfs4Status::Io, bytes_copied: 0 } }]);
        later.minorversion = 2;
        assert_eq!(d.handle_compound(&later).status, Nfs4Status::Ok);
        session.release_unsent(again);
    }

    #[test]
    fn device_notifications_decode_under_both_readings_of_the_mask() {
        let mut change = 1u32.to_be_bytes().to_vec(); // layout type
        change.extend_from_slice(&[9; 16]);
        change.extend_from_slice(&1u32.to_be_bytes()); // immediate
        let mut delete = 4u32.to_be_bytes().to_vec();
        delete.extend_from_slice(&[8; 16]);

        let want_change = DeviceNotification::Change { layout_type: LayoutType4::NfsV41Files, deviceid: [9; 16], immediate: true };
        let want_delete = DeviceNotification::Delete { layout_type: LayoutType4::FlexFiles, deviceid: [8; 16] };

        // RFC 8881: bit 1 is CHANGE, bit 2 is DELETE.
        assert_eq!(Notify4 { mask: vec![1 << 1], vals: change.clone() }.device_changes().unwrap(), [want_change]);
        assert_eq!(Notify4 { mask: vec![1 << 2], vals: delete.clone() }.device_changes().unwrap(), [want_delete]);
        // Both at once, in bit order.
        assert_eq!(Notify4 { mask: vec![0b110], vals: [change.clone(), delete.clone()].concat() }.device_changes().unwrap(), [want_change, want_delete]);
        // Linux: the word is the type. A word of 2 means DELETE there but
        // is bit 1 (CHANGE) by the RFC; the length settles it.
        assert_eq!(Notify4 { mask: vec![1], vals: change.clone() }.device_changes().unwrap(), [want_change]);
        assert_eq!(Notify4 { mask: vec![2], vals: delete.clone() }.device_changes().unwrap(), [want_delete]);
        // Neither reading fits.
        assert!(Notify4 { mask: vec![2], vals: vec![0; 7] }.device_changes().is_err());
        // Linux bitmask 3 = CHANGE | DELETE (44 bytes).
        assert_eq!(Notify4 { mask: vec![3], vals: [change.clone(), delete.clone()].concat() }.device_changes().unwrap(), [want_change, want_delete]);
        // Many unknown bits in mask must not overflow/panic and must reject
        // even when vals.len() happens to be 20 or 24.
        assert!(Notify4 { mask: vec![0xFFFF_FFF8, 0xFFFF_FFFF], vals: change }.device_changes().is_err());
        assert!(Notify4 { mask: vec![0x0000_00F0], vals: delete }.device_changes().is_err());
    }

    #[test]
    fn minor_version_mismatch_is_checked_before_decoding_ops() {
        let d = dispatcher();
        // tag "hi", minorversion 99, ident 0, followed by garbage op bytes.
        let wire = [0, 0, 0, 2, b'h', b'i', 0, 0, 0, 0, 0, 99, 0, 0, 0, 0, 0xFF, 0xFF];
        let CbRpcReply::Success(reply) = d.handle_rpc(NFS4_CALLBACK_PROGRAM, 1, CB_PROC_COMPOUND, &wire) else { panic!("expected CB_COMPOUND4res with MINOR_VERS_MISMATCH") };
        let decoded = CbCompoundRes::unpack_cached(&reply).unwrap();
        assert_eq!((decoded.status, decoded.tag.as_str(), decoded.results.len()), (Nfs4Status::MinorVersMismatch, "hi", 0));
    }

    #[test]
    fn first_op_illegal_and_bad_high_slot_and_wraparound() {
        let d = dispatcher();
        // First op is illegal in v4.1: must return OP_CB_ILLEGAL / OpIllegal, not OpNotInSession.
        let res = d.handle_compound(&compound(vec![CbArgOp::Illegal(999)]));
        assert_eq!((res.status, res.results[0].opnum), (Nfs4Status::OpIllegal, OP_CB_ILLEGAL));
        let res = d.handle_compound(&compound(vec![CbArgOp::Offload { fh: vec![1], stateid: sid(1), info: OffloadInfo4::Failed { status: Nfs4Status::Io, bytes_copied: 0 } }]));
        assert_eq!((res.status, res.results[0].opnum), (Nfs4Status::OpIllegal, OP_CB_ILLEGAL));

        // highest_slotid >= table_size returns BadHighSlot.
        let bad_high = CbArgOp::Sequence { sessionid: SESSION, sequenceid: 1, slotid: 0, highest_slotid: 2, cachethis: false, referring_call_lists: vec![] };
        assert_eq!(d.handle_compound(&compound(vec![bad_high])).status, Nfs4Status::BadHighSlot);

        // Sequence ID wraparound: u32::MAX -> 0 works on an initialized slot.
        {
            let mut sessions = d.sessions.lock().unwrap();
            let slot = &mut sessions.get_mut(&SESSION).unwrap().slots[0];
            slot.initialized = true;
            slot.sequenceid = u32::MAX;
        }
        assert_eq!(d.handle_compound(&compound(vec![seq(0, 0)])).status, Nfs4Status::Ok);
        assert_eq!(d.handle_compound(&compound(vec![seq(1, 0)])).status, Nfs4Status::Ok);
    }

    #[test]
    fn backchannel_attrs_limits_and_retry_uncached_rep() {
        let d = CallbackDispatcher::new(NFS4_CALLBACK_PROGRAM, CbState::new());
        let attrs = ChannelAttrs4 { headerpadsize: 0, maxrequestsize: 4096, maxresponsesize: 1024, maxresponsesize_cached: 16, maxoperations: 2, maxrequests: 2, rdma_ird: None };
        d.add_session_with_attrs(SESSION, 1, attrs);
        d.set_target_highest_slotid(&SESSION, 0);

        // Wrong minor version on bound session is rejected.
        let mut wrong_minor = compound(vec![seq(1, 0)]);
        wrong_minor.minorversion = 2;
        assert_eq!(d.handle_compound(&wrong_minor).status, Nfs4Status::BadSession);

        // Too many ops (> maxoperations = 2).
        let too_many = compound(vec![seq(1, 0), CbArgOp::RecallSlot { target_highest_slotid: 0 }, CbArgOp::RecallSlot { target_highest_slotid: 0 }]);
        assert_eq!(d.handle_compound(&too_many).status, Nfs4Status::TooManyOps);

        // cachethis = false with reply > maxresponsesize_cached (16): succeeds uncached,
        // and retry returns [CB_SEQUENCE(Ok), op2(RetryUncachedRep)] per RFC 8881 sec. 2.10.6.1.3!
        let uncached = CbArgOp::Sequence { sessionid: SESSION, sequenceid: 1, slotid: 0, highest_slotid: 0, cachethis: false, referring_call_lists: vec![] };
        let req = compound(vec![uncached.clone(), CbArgOp::RecallSlot { target_highest_slotid: 0 }]);
        let first = d.handle_compound(&req);
        assert_eq!(first.status, Nfs4Status::Ok);
        assert!(matches!(first.results[0].data, CbResData::Sequence { target_highest_slotid: 0, .. }));
        let retry = d.handle_compound(&req);
        assert_eq!(retry.status, Nfs4Status::RetryUncachedRep);
        assert_eq!((retry.results[0].opnum, retry.results[0].status), (OP_CB_SEQUENCE, Nfs4Status::Ok));
        assert_eq!((retry.results[1].opnum, retry.results[1].status), (OP_CB_RECALL_SLOT, Nfs4Status::RetryUncachedRep));

        // cachethis = true with reply > maxresponsesize_cached returns RepTooBigToCache.
        let req2 = compound(vec![seq(2, 0), CbArgOp::RecallSlot { target_highest_slotid: 0 }]);
        assert_eq!(d.handle_compound(&req2).status, Nfs4Status::RepTooBigToCache);
    }

    #[test]
    fn cb_state_delegated_timestamps_fh_binding_layout_seqid_and_recall_any_mask() {
        use crate::attr::{Attr4, FATTR4_CHANGE, FATTR4_SIZE, FATTR4_TIME_DELEG_ACCESS, FATTR4_TIME_DELEG_MODIFY};

        let d = dispatcher();
        let t_acc = NfsTime4 { seconds: 1000, nseconds: 5 };
        let t_mod = NfsTime4 { seconds: 2000, nseconds: 9 };
        d.handler().set_delegated_attrs(&[1], DelegatedAttrs::write(512, 10).with_deleg_times(Some(t_acc), Some(t_mod)));
        let req = AttrRequest::of(&[FATTR4_CHANGE, FATTR4_SIZE, FATTR4_TIME_DELEG_ACCESS, FATTR4_TIME_DELEG_MODIFY]);
        let res = d.handle_compound(&compound(vec![seq(1, 0), CbArgOp::Getattr { fh: vec![1], attr_request: req }]));
        assert_eq!(res.status, Nfs4Status::Ok);
        let CbResData::Getattr(attrs) = &res.results[1].data else { panic!("{:?}", res.results[1]) };
        assert_eq!(attrs.attrs().unwrap(), [Attr4::Change(10), Attr4::Size(512), Attr4::TimeDelegAccess(t_acc), Attr4::TimeDelegModify(t_mod)]);

        // hold_delegation_for catches mismatched filehandles with BadHandle.
        d.handler().hold_delegation_for(&sid(7), &[1, 2]);
        assert_eq!(d.handle_compound(&compound(vec![seq(2, 0), CbArgOp::Recall { stateid: sid(7), truncate: false, fh: vec![9, 9] }])).status, Nfs4Status::BadHandle);
        assert_eq!(d.handle_compound(&compound(vec![seq(3, 0), CbArgOp::Recall { stateid: sid(7), truncate: false, fh: vec![1, 2] }])).status, Nfs4Status::Ok);

        // hold_layout_state validates iomode, length, seqid==0, and RFC 8881 sec. 12.5.5.2.1.2 Delay.
        let lsid = Stateid4 { seqid: 2, other: [0xAA; 12] };
        d.handler().hold_layout_state(&[5], LayoutType4::NfsV41Files, LayoutIoMode4::Rw, lsid, 0, 4096);
        let mk_recall = |iomode, len, seqid| CbArgOp::LayoutRecall { layout_type: LayoutType4::NfsV41Files, iomode, changed: false, recall: LayoutRecall4::File { fh: vec![5], offset: 0, length: len, stateid: Stateid4 { seqid, other: lsid.other } } };
        assert_eq!(d.handle_compound(&compound(vec![seq(4, 0), mk_recall(LayoutIoMode4::Unknown(99), 4096, 3)])).status, Nfs4Status::BadIoMode);
        assert_eq!(d.handle_compound(&compound(vec![seq(5, 0), mk_recall(LayoutIoMode4::Rw, 0, 3)])).status, Nfs4Status::Inval);
        assert_eq!(d.handle_compound(&compound(vec![seq(6, 0), mk_recall(LayoutIoMode4::Rw, 4096, 0)])).status, Nfs4Status::BadStateid);
        // seqid 4 is > next_seqid(2) == 3 -> overtook an in-flight LAYOUTGET -> Delay.
        assert_eq!(d.handle_compound(&compound(vec![seq(7, 0), mk_recall(LayoutIoMode4::Rw, 4096, 4)])).status, Nfs4Status::Delay);
        // seqid 3 == next_seqid(2) -> accepted.
        assert_eq!(d.handle_compound(&compound(vec![seq(8, 0), mk_recall(LayoutIoMode4::Rw, 4096, 3)])).status, Nfs4Status::Ok);

        // CB_RECALL_ANY rejects undefined bits in type_mask with Inval (RFC 8881 sec. 20.6.3).
        assert_eq!(d.handle_compound(&compound(vec![seq(9, 0), CbArgOp::RecallAny { objects_to_keep: 1, type_mask: vec![1 << 7] }])).status, Nfs4Status::Inval);
        assert_eq!(d.handle_compound(&compound(vec![seq(10, 0), CbArgOp::RecallAny { objects_to_keep: 1, type_mask: vec![(1 << 0) | (1 << 16)] }])).status, Nfs4Status::Ok);
    }
}
