//! File attributes: every attribute of NFSv4.0, 4.1 and 4.2, typed.
//!
//! An NFSv4 attribute set travels as an `fattr4` ([RFC 7530] sec. 5): a
//! bitmap naming the attributes present, and one opaque holding their values
//! back to back in attribute-number order. Nothing in the opaque says where
//! one value ends, so reading attribute N takes knowing the encoding of every
//! attribute below it.
//!
//! [`Attr4`] is that knowledge: one variant per attribute number, 0 through
//! 86, covering RFC 7530, [RFC 8881] sec. 5, [RFC 7862] sec. 12.2, the
//! umask attribute of RFC 8275, the extended-attribute support flag of
//! RFC 8276, and the delegation attributes of RFC 9754.
//!
//! - Build a set to send with [`Fattr4::from_attrs`].
//! - Read every attribute of a reply with [`Fattr4::attrs`].
//! - For the handful a file listing needs, [`Fattr4Decoded`] is a struct of
//!   options with everything else kept in [`Fattr4Decoded::other`].
//!
//! [RFC 7530]: https://www.rfc-editor.org/rfc/rfc7530
//! [RFC 8881]: https://www.rfc-editor.org/rfc/rfc8881
//! [RFC 7862]: https://www.rfc-editor.org/rfc/rfc7862

use std::io::{Read, Write};

use crate::wire::{AttrRequest, Fattr4, Fs4Location, Fs4Locations, Fs4Pathname, Nfs4Status, NfsAce4, NfsFtype4, NfsTime4, SecLabel4};
use crate::wire_v41::{LayoutHint4, LayoutType4};
use crate::wire_v42::ChangeAttrType4;
use crate::xdr::{Dec, Enc, decode_exact, encode_to_vec};

// ---------------------------------------------------------------------------
// Attribute value constants (RFC 8881, RFC 9754)
// ---------------------------------------------------------------------------

// `fs4_status_type` (RFC 8881 sec. 11.18).
/// Fixed file system (`STATUS4_FIXED`, 1).
pub const STATUS4_FIXED: u32 = 1;
/// Updated read-only replica (`STATUS4_UPDATED`, 2).
pub const STATUS4_UPDATED: u32 = 2;
/// Versioned snapshot (`STATUS4_VERSIONED`, 3).
pub const STATUS4_VERSIONED: u32 = 3;
/// Writable file system (`STATUS4_WRITABLE`, 4).
pub const STATUS4_WRITABLE: u32 = 4;
/// Referral (`STATUS4_REFERRAL`, 5).
pub const STATUS4_REFERRAL: u32 = 5;

// `fs_locations_info4` flags and `fls_info` byte indices (RFC 8881 sec. 11.17).
/// Variable substitution applies to pathnames (`FSLI4IF_VAR_SUB`).
pub const FSLI4IF_VAR_SUB: u32 = 0x0000_0001;
/// Index of general flags in `FsLocationsServer4::info` (`FSLI4BX_GFLAGS`).
pub const FSLI4BX_GFLAGS: usize = 0;
/// Index of transport flags in `FsLocationsServer4::info` (`FSLI4BX_TFLAGS`).
pub const FSLI4BX_TFLAGS: usize = 1;
/// Index of simultaneous-use class (`FSLI4BX_CLSIMUL`).
pub const FSLI4BX_CLSIMUL: usize = 2;
/// Index of filehandle-equivalence class (`FSLI4BX_CLHANDLE`).
pub const FSLI4BX_CLHANDLE: usize = 3;
/// Index of fileid-equivalence class (`FSLI4BX_CLFILEID`).
pub const FSLI4BX_CLFILEID: usize = 4;
/// Index of write-verifier-equivalence class (`FSLI4BX_CLWRITEVER`).
pub const FSLI4BX_CLWRITEVER: usize = 5;
/// Index of change-attribute-equivalence class (`FSLI4BX_CLCHANGE`).
pub const FSLI4BX_CLCHANGE: usize = 6;
/// Index of readdir-cookie-equivalence class (`FSLI4BX_CLREADDIR`).
pub const FSLI4BX_CLREADDIR: usize = 7;
/// Index of read preference rank (`FSLI4BX_READRANK`).
pub const FSLI4BX_READRANK: usize = 8;
/// Index of write preference rank (`FSLI4BX_WRITERANK`).
pub const FSLI4BX_WRITERANK: usize = 9;
/// Index of read preference order (`FSLI4BX_READORDER`).
pub const FSLI4BX_READORDER: usize = 10;
/// Index of write preference order (`FSLI4BX_WRITEORDER`).
pub const FSLI4BX_WRITEORDER: usize = 11;

/// General flag: replica is writable (`FSLI4GF_WRITABLE`).
pub const FSLI4GF_WRITABLE: u8 = 0x01;
/// General flag: this entry is the server answering the request (`FSLI4GF_CUR_REQ`).
pub const FSLI4GF_CUR_REQ: u8 = 0x02;
/// General flag: file system is absent at this server (`FSLI4GF_ABSENT`).
pub const FSLI4GF_ABSENT: u8 = 0x04;
/// General flag: file system is being migrated away (`FSLI4GF_GOING`).
pub const FSLI4GF_GOING: u8 = 0x08;
/// General flag: file system is split across entries (`FSLI4GF_SPLIT`).
pub const FSLI4GF_SPLIT: u8 = 0x10;

/// Transport flag: RDMA is supported (`FSLI4TF_RDMA`).
pub const FSLI4TF_RDMA: u8 = 0x01;

// `mdsthreshold` hint bit numbers (RFC 8881 sec. 3.3.22).
/// Files smaller than this are read through the MDS (`TH4_READ_SIZE`, bit 0).
pub const TH4_READ_SIZE: u32 = 0;
/// Files smaller than this are written through the MDS (`TH4_WRITE_SIZE`, bit 1).
pub const TH4_WRITE_SIZE: u32 = 1;
/// Reads smaller than this go through the MDS (`TH4_READ_IOSIZE`, bit 2).
pub const TH4_READ_IOSIZE: u32 = 2;
/// Writes smaller than this go through the MDS (`TH4_WRITE_IOSIZE`, bit 3).
pub const TH4_WRITE_IOSIZE: u32 = 3;

/// Infinite retention duration (`RET4_DURATION_INFINITE`, RFC 8881 sec. 5.13.1).
pub const RET4_DURATION_INFINITE: u64 = 0xffff_ffff_ffff_ffff;

// `fs_charset_cap` bits (RFC 8881 sec. 14.4).
/// File system may contain non-UTF-8 names (`FSCHARSET_CAP4_CONTAINS_NON_UTF8`).
pub const FSCHARSET_CAP4_CONTAINS_NON_UTF8: u32 = 0x0000_0001;
/// File system allows only UTF-8 names (`FSCHARSET_CAP4_ALLOWS_ONLY_UTF8`).
pub const FSCHARSET_CAP4_ALLOWS_ONLY_UTF8: u32 = 0x0000_0002;

// `open_arguments4` bitmap bit numbers (RFC 9754 sec. 3.1).
/// `oa_share_access` bit: `OPEN4_SHARE_ACCESS_READ` supported.
pub const OPEN_ARGS_SHARE_ACCESS_READ: u32 = 1;
/// `oa_share_access` bit: `OPEN4_SHARE_ACCESS_WRITE` supported.
pub const OPEN_ARGS_SHARE_ACCESS_WRITE: u32 = 2;
/// `oa_share_access` bit: `OPEN4_SHARE_ACCESS_BOTH` supported.
pub const OPEN_ARGS_SHARE_ACCESS_BOTH: u32 = 3;

/// `oa_share_deny` bit: `OPEN4_SHARE_DENY_NONE` supported.
pub const OPEN_ARGS_SHARE_DENY_NONE: u32 = 0;
/// `oa_share_deny` bit: `OPEN4_SHARE_DENY_READ` supported.
pub const OPEN_ARGS_SHARE_DENY_READ: u32 = 1;
/// `oa_share_deny` bit: `OPEN4_SHARE_DENY_WRITE` supported.
pub const OPEN_ARGS_SHARE_DENY_WRITE: u32 = 2;
/// `oa_share_deny` bit: `OPEN4_SHARE_DENY_BOTH` supported.
pub const OPEN_ARGS_SHARE_DENY_BOTH: u32 = 3;

/// `oa_share_access_want` bit: `OPEN4_SHARE_ACCESS_WANT_ANY_DELEG` supported.
pub const OPEN_ARGS_SHARE_ACCESS_WANT_ANY_DELEG: u32 = 3;
/// `oa_share_access_want` bit: `OPEN4_SHARE_ACCESS_WANT_NO_DELEG` supported.
pub const OPEN_ARGS_SHARE_ACCESS_WANT_NO_DELEG: u32 = 4;
/// `oa_share_access_want` bit: `OPEN4_SHARE_ACCESS_WANT_CANCEL` supported.
pub const OPEN_ARGS_SHARE_ACCESS_WANT_CANCEL: u32 = 5;
/// `oa_share_access_want` bit: `OPEN4_SHARE_ACCESS_WANT_SIGNAL_DELEG_WHEN_RESRC_AVAIL` supported.
pub const OPEN_ARGS_SHARE_ACCESS_WANT_SIGNAL_DELEG_WHEN_RESRC_AVAIL: u32 = 17;
/// `oa_share_access_want` bit: `OPEN4_SHARE_ACCESS_WANT_PUSH_DELEG_WHEN_UNCONTENDED` supported.
pub const OPEN_ARGS_SHARE_ACCESS_WANT_PUSH_DELEG_WHEN_UNCONTENDED: u32 = 18;
/// `oa_share_access_want` bit: `OPEN4_SHARE_ACCESS_WANT_DELEG_TIMESTAMPS` supported.
pub const OPEN_ARGS_SHARE_ACCESS_WANT_DELEG_TIMESTAMPS: u32 = 20;
/// `oa_share_access_want` bit: `OPEN4_SHARE_ACCESS_WANT_OPEN_XOR_DELEGATION` supported.
pub const OPEN_ARGS_SHARE_ACCESS_WANT_OPEN_XOR_DELEGATION: u32 = 21;

/// `oa_open_claim` bit: `CLAIM_NULL` supported.
pub const OPEN_ARGS_OPEN_CLAIM_NULL: u32 = 0;
/// `oa_open_claim` bit: `CLAIM_PREVIOUS` supported.
pub const OPEN_ARGS_OPEN_CLAIM_PREVIOUS: u32 = 1;
/// `oa_open_claim` bit: `CLAIM_DELEGATE_CUR` supported.
pub const OPEN_ARGS_OPEN_CLAIM_DELEGATE_CUR: u32 = 2;
/// `oa_open_claim` bit: `CLAIM_DELEGATE_PREV` supported.
pub const OPEN_ARGS_OPEN_CLAIM_DELEGATE_PREV: u32 = 3;
/// `oa_open_claim` bit: `CLAIM_FH` supported.
pub const OPEN_ARGS_OPEN_CLAIM_FH: u32 = 4;
/// `oa_open_claim` bit: `CLAIM_DELEG_CUR_FH` supported.
pub const OPEN_ARGS_OPEN_CLAIM_DELEG_CUR_FH: u32 = 5;
/// `oa_open_claim` bit: `CLAIM_DELEG_PREV_FH` supported.
pub const OPEN_ARGS_OPEN_CLAIM_DELEG_PREV_FH: u32 = 6;

/// `oa_create_mode` bit: `UNCHECKED4` supported.
pub const OPEN_ARGS_CREATEMODE_UNCHECKED4: u32 = 0;
/// `oa_create_mode` bit: `GUARDED4` supported.
pub const OPEN_ARGS_CREATE_MODE_GUARDED: u32 = 1;
/// `oa_create_mode` bit: `EXCLUSIVE4` supported.
pub const OPEN_ARGS_CREATEMODE_EXCLUSIVE4: u32 = 2;
/// `oa_create_mode` bit: `EXCLUSIVE4_1` supported.
pub const OPEN_ARGS_CREATE_MODE_EXCLUSIVE4_1: u32 = 3;

// ---------------------------------------------------------------------------
// Bitmaps
// ---------------------------------------------------------------------------

/// A `bitmap4` with the given bit numbers set: bit `n` is bit `n % 32` of
/// word `n / 32` (RFC 7530 sec. 2.2). The result has no trailing zero words.
#[must_use]
pub fn bitmap_of(bits: &[u32]) -> Vec<u32> {
    let mut words: Vec<u32> = Vec::new();
    for &bit in bits {
        let word = (bit / 32) as usize;
        if words.len() <= word {
            words.resize(word + 1, 0);
        }
        if let Some(w) = words.get_mut(word) {
            *w |= 1 << (bit % 32);
        }
    }
    words
}

/// The bit numbers set in a `bitmap4`, ascending.
pub fn bitmap_bits(words: &[u32]) -> impl Iterator<Item = u32> + '_ {
    words.iter().enumerate().flat_map(|(i, &word)| {
        // A bitmap long enough to overflow a u32 bit number cannot arrive in
        // a reply of bounded size; saturating keeps the arithmetic total.
        let base = u32::try_from(i).unwrap_or(u32::MAX).saturating_mul(32);
        (0..32).filter(move |bit| word & (1 << bit) != 0).map(move |bit| base.saturating_add(bit))
    })
}

/// Whether bit `bit` is set in a `bitmap4`.
#[must_use]
pub fn bitmap_has(words: &[u32], bit: u32) -> bool {
    words.get((bit / 32) as usize).is_some_and(|w| w & (1 << (bit % 32)) != 0)
}

// ---------------------------------------------------------------------------
// Attribute value types
// ---------------------------------------------------------------------------

/// A file system identifier (`fsid4`, RFC 7530 sec. 2.2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Fsid4 {
    /// Major part.
    pub major: u64,
    /// Minor part.
    pub minor: u64,
}

/// Device numbers of a block or character device (`specdata4`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Specdata4 {
    /// Major device number.
    pub specdata1: u32,
    /// Minor device number.
    pub specdata2: u32,
}

/// How to set a time attribute (`settime4`, RFC 7530 sec. 2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetTime4 {
    /// Use the server's clock (`SET_TO_SERVER_TIME4`).
    ServerTime,
    /// Use this time (`SET_TO_CLIENT_TIME4`).
    ClientTime(NfsTime4),
}

/// An NFSv4.1 ACL with its flags (`nfsacl41`, RFC 8881 sec. 6.4.3): the
/// value of the `dacl` and `sacl` attributes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NfsAcl41 {
    /// `ACL4_*` flags: auto-inherit, protected, defaulted.
    pub flag: u32,
    /// The entries.
    pub aces: Vec<NfsAce4>,
}

/// Server file-system policy version (`change_policy4`, RFC 8881 sec. 3.3.6 &
/// sec. 5.8.2.5). A change in either part indicates that server file-system
/// policy (such as `fs_locations`, read-only/read-write mode, or security
/// flavors) has changed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChangePolicy4 {
    /// Major part.
    pub major: u64,
    /// Minor part.
    pub minor: u64,
}

/// Where a file system's contents come from (`fs4_status`, RFC 8881
/// sec. 11.18).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fs4Status {
    /// The file system is not present on this server.
    pub absent: bool,
    /// `STATUS4_*`: 1 fixed, 2 updated, 3 versioned, 4 writable, 5 referral.
    pub status_type: u32,
    /// What the file system is a copy of.
    pub source: String,
    /// Which version of the source this is.
    pub current: String,
    /// How far behind the source it may be, in seconds; negative when
    /// unknown.
    pub age: i32,
    /// When this version was made.
    pub version: NfsTime4,
}

/// One server holding a replica (`fs_locations_server4`, RFC 8881
/// sec. 11.17.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FsLocationsServer4 {
    /// How current the replica is, in seconds behind; negative when unknown.
    pub currency: i32,
    /// Flags, class numbers, ranks and orders, indexed by `FSLI4BX_*`.
    pub info: Vec<u8>,
    /// The server's name or address.
    pub server: String,
}

/// Replicas that share a root path (`fs_locations_item4`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FsLocationsItem4 {
    /// The servers.
    pub entries: Vec<FsLocationsServer4>,
    /// The file system's root within each server's namespace.
    pub rootpath: Fs4Pathname,
}

/// Where a file system can be found, in detail (`fs_locations_info4`,
/// RFC 8881 sec. 11.17): the value of the `fs_locations_info` attribute.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FsLocationsInfo4 {
    /// `FSLI4IF_*` flags.
    pub flags: u32,
    /// How long the information may be cached, in seconds.
    pub valid_for: i32,
    /// The file system's root in this server's namespace.
    pub fs_root: Fs4Pathname,
    /// The replicas.
    pub items: Vec<FsLocationsItem4>,
}

/// When a client should use a layout instead of the metadata server
/// (`threshold_item4`, RFC 8881 sec. 3.3.22).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThresholdItem4 {
    /// The layout type the thresholds apply to.
    pub layout_type: LayoutType4,
    /// Which thresholds follow: [`TH4_READ_SIZE`] (0), [`TH4_WRITE_SIZE`] (1),
    /// [`TH4_READ_IOSIZE`] (2), [`TH4_WRITE_IOSIZE`] (3).
    pub hintset: Vec<u32>,
    /// The thresholds, encoded like attribute values: one `length4` per bit
    /// of `hintset`, in bit order. See [`thresholds`](Self::thresholds).
    pub hintlist: Vec<u8>,
}

/// The four thresholds of a [`ThresholdItem4`], each present when its bit
/// was set.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Thresholds4 {
    /// Files smaller than this are read through the metadata server.
    pub read_size: Option<u64>,
    /// Files smaller than this are written through the metadata server.
    pub write_size: Option<u64>,
    /// Reads smaller than this go through the metadata server.
    pub read_iosize: Option<u64>,
    /// Writes smaller than this go through the metadata server.
    pub write_iosize: Option<u64>,
}

impl ThresholdItem4 {
    /// Encode `thresholds` for `layout_type` into a [`ThresholdItem4`].
    #[must_use]
    pub fn from_thresholds(layout_type: LayoutType4, thresholds: Thresholds4) -> Self {
        let mut bits = Vec::new();
        let mut hintlist = Vec::new();
        for (bit, value) in [(TH4_READ_SIZE, thresholds.read_size), (TH4_WRITE_SIZE, thresholds.write_size), (TH4_READ_IOSIZE, thresholds.read_iosize), (TH4_WRITE_IOSIZE, thresholds.write_iosize)] {
            if let Some(v) = value {
                bits.push(bit);
                hintlist.extend_from_slice(&v.to_be_bytes());
            }
        }
        Self { layout_type, hintset: bitmap_of(&bits), hintlist }
    }

    /// Decode `hintlist` according to `hintset`.
    ///
    /// # Errors
    ///
    /// Returns an error when the list is shorter or longer than the bits
    /// call for, or when a bit above [`TH4_WRITE_IOSIZE`] is set.
    pub fn thresholds(&self) -> onc_xdr::Result<Thresholds4> {
        decode_exact(&self.hintlist, |d| {
            let mut t = Thresholds4::default();
            for bit in bitmap_bits(&self.hintset) {
                let slot = match bit {
                    TH4_READ_SIZE => &mut t.read_size,
                    TH4_WRITE_SIZE => &mut t.write_size,
                    TH4_READ_IOSIZE => &mut t.read_iosize,
                    TH4_WRITE_IOSIZE => &mut t.write_iosize,
                    other => return Err(onc_xdr::Error::InvalidEnumValue(other)),
                };
                *slot = Some(d.u64()?);
            }
            Ok(t)
        })
    }
}

/// A retention period as read (`retention_get4`, RFC 8881 sec. 5.13).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RetentionGet4 {
    /// Seconds of retention; `u64::MAX` (`RET4_DURATION_INFINITE`) is
    /// forever.
    pub duration: u64,
    /// When retention began; absent when it is not in force.
    pub begin_time: Option<NfsTime4>,
}

/// A retention period as set (`retention_set4`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RetentionSet4 {
    /// Put retention in force.
    pub enable: bool,
    /// Seconds of retention; absent to leave the duration as it is.
    pub duration: Option<u64>,
}

/// Mode bits to change and the mask selecting them (`mode_masked4`,
/// RFC 8881 sec. 6.2.5).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ModeMasked4 {
    /// Values for the selected bits.
    pub value_to_set: u32,
    /// Which bits to change.
    pub mask_bits: u32,
}

/// A mode and the umask to apply to it when the parent directory has no
/// inheritable ACL (`mode_umask4`, RFC 8275 sec. 5).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ModeUmask4 {
    /// The mode the application asked for.
    pub mode: u32,
    /// The process's umask.
    pub umask: u32,
}

/// What a server's OPEN supports (`open_arguments4`, RFC 9754 sec. 3): one
/// bitmap per OPEN argument, a bit set for each value the server accepts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpenArguments4 {
    /// Supported `share_access` values (`OPEN_ARGS_SHARE_ACCESS_*`).
    pub share_access: Vec<u32>,
    /// Supported `share_deny` values (`OPEN_ARGS_SHARE_DENY_*`).
    pub share_deny: Vec<u32>,
    /// Supported delegation wants (`OPEN_ARGS_SHARE_ACCESS_WANT_*`).
    pub share_access_want: Vec<u32>,
    /// Supported claim types (`OPEN_ARGS_OPEN_CLAIM_*`).
    pub open_claim: Vec<u32>,
    /// Supported create modes (`OPEN_ARGS_CREATEMODE_*` / `OPEN_ARGS_CREATE_MODE_*`).
    pub create_mode: Vec<u32>,
}

impl OpenArguments4 {
    /// True when the server supports the given `OPEN_ARGS_SHARE_ACCESS_*` bit.
    #[must_use]
    pub fn supports_share_access(&self, bit: u32) -> bool {
        bitmap_has(&self.share_access, bit)
    }

    /// True when the server supports the given `OPEN_ARGS_SHARE_DENY_*` bit.
    #[must_use]
    pub fn supports_share_deny(&self, bit: u32) -> bool {
        bitmap_has(&self.share_deny, bit)
    }

    /// True when the server supports the given `OPEN_ARGS_SHARE_ACCESS_WANT_*` bit.
    #[must_use]
    pub fn supports_want(&self, bit: u32) -> bool {
        bitmap_has(&self.share_access_want, bit)
    }

    /// True when the server supports the given `OPEN_ARGS_OPEN_CLAIM_*` bit.
    #[must_use]
    pub fn supports_claim(&self, bit: u32) -> bool {
        bitmap_has(&self.open_claim, bit)
    }

    /// True when the server supports the given `OPEN_ARGS_CREATE*` bit.
    #[must_use]
    pub fn supports_create_mode(&self, bit: u32) -> bool {
        bitmap_has(&self.create_mode, bit)
    }

    /// True when the server supports delegated timestamps
    /// (`OPEN_ARGS_SHARE_ACCESS_WANT_DELEG_TIMESTAMPS`, RFC 9754 sec. 5).
    #[must_use]
    pub fn supports_deleg_timestamps(&self) -> bool {
        self.supports_want(OPEN_ARGS_SHARE_ACCESS_WANT_DELEG_TIMESTAMPS)
    }

    /// True when the server supports `OPEN_XOR_DELEGATION`
    /// (`OPEN_ARGS_SHARE_ACCESS_WANT_OPEN_XOR_DELEGATION`, RFC 9754 sec. 4).
    #[must_use]
    pub fn supports_open_xor_delegation(&self) -> bool {
        self.supports_want(OPEN_ARGS_SHARE_ACCESS_WANT_OPEN_XOR_DELEGATION)
    }
}

/// A value that can be one attribute's contents.
trait AttrVal: Sized {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>);
    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self>;
}

impl AttrVal for u32 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(*self);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        d.u32()
    }
}

impl AttrVal for u64 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u64(*self);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        d.u64()
    }
}

impl AttrVal for bool {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.bool(*self);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        d.bool()
    }
}

impl AttrVal for String {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.string(self);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        d.string()
    }
}

/// Variable-length opaque. (`u8` itself is not an [`AttrVal`], so this does
/// not overlap the counted-array impl below.)
impl AttrVal for Vec<u8> {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.opaque(self);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        d.opaque()
    }
}

/// A counted array; with `u32` elements, a `bitmap4`.
impl<T: AttrVal> AttrVal for Vec<T> {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.list(self, |e, item| item.enc(e));
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        d.list(T::dec)
    }
}

impl AttrVal for NfsTime4 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.enc(self);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        d.dec()
    }
}

impl AttrVal for NfsFtype4 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.as_u32());
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self::from_u32(d.u32()?))
    }
}

impl AttrVal for LayoutType4 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.as_u32());
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self::from_u32(d.u32()?))
    }
}

impl AttrVal for ChangeAttrType4 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.as_u32());
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self::from_u32(d.u32()?))
    }
}

impl AttrVal for NfsAce4 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.put(self);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        d.get()
    }
}

impl AttrVal for Fsid4 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u64(self.major);
        e.u64(self.minor);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { major: d.u64()?, minor: d.u64()? })
    }
}

impl AttrVal for Specdata4 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.specdata1);
        e.u32(self.specdata2);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { specdata1: d.u32()?, specdata2: d.u32()? })
    }
}

impl AttrVal for SetTime4 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        match self {
            Self::ServerTime => {
                e.u32(0);
            },
            Self::ClientTime(t) => {
                e.u32(1);
                e.enc(t);
            },
        }
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        // The union's default arm is void, so any discriminant but
        // SET_TO_CLIENT_TIME4 carries nothing.
        if d.u32()? == 1 { Ok(Self::ClientTime(d.dec()?)) } else { Ok(Self::ServerTime) }
    }
}

impl AttrVal for NfsAcl41 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.flag);
        self.aces.enc(e);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { flag: d.u32()?, aces: AttrVal::dec(d)? })
    }
}

impl AttrVal for ChangePolicy4 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u64(self.major);
        e.u64(self.minor);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { major: d.u64()?, minor: d.u64()? })
    }
}

impl AttrVal for Fs4Pathname {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        self.0.enc(e);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self(AttrVal::dec(d)?))
    }
}

impl AttrVal for Fs4Location {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        self.servers.enc(e);
        self.rootpath.enc(e);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { servers: AttrVal::dec(d)?, rootpath: AttrVal::dec(d)? })
    }
}

impl AttrVal for Fs4Locations {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        self.fs_root.enc(e);
        self.locations.enc(e);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { fs_root: AttrVal::dec(d)?, locations: AttrVal::dec(d)? })
    }
}

impl AttrVal for Fs4Status {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.bool(self.absent);
        e.u32(self.status_type);
        e.string(&self.source);
        e.string(&self.current);
        e.u32(self.age.cast_unsigned());
        e.enc(&self.version);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { absent: d.bool()?, status_type: d.u32()?, source: d.string()?, current: d.string()?, age: d.u32()?.cast_signed(), version: d.dec()? })
    }
}

impl AttrVal for LayoutHint4 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.enc(self);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        d.dec()
    }
}

impl AttrVal for FsLocationsServer4 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.currency.cast_unsigned());
        e.opaque(&self.info);
        e.string(&self.server);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { currency: d.u32()?.cast_signed(), info: d.opaque()?, server: d.string()? })
    }
}

impl AttrVal for FsLocationsItem4 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        self.entries.enc(e);
        self.rootpath.enc(e);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { entries: AttrVal::dec(d)?, rootpath: AttrVal::dec(d)? })
    }
}

impl AttrVal for FsLocationsInfo4 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.flags);
        e.u32(self.valid_for.cast_unsigned());
        self.fs_root.enc(e);
        self.items.enc(e);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { flags: d.u32()?, valid_for: d.u32()?.cast_signed(), fs_root: AttrVal::dec(d)?, items: AttrVal::dec(d)? })
    }
}

impl AttrVal for ThresholdItem4 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.layout_type.as_u32());
        e.bitmap(&self.hintset);
        e.opaque(&self.hintlist);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { layout_type: LayoutType4::from_u32(d.u32()?), hintset: d.bitmap()?, hintlist: d.opaque()? })
    }
}

impl AttrVal for RetentionGet4 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u64(self.duration);
        // rg_begin_time<1>: a counted array of at most one.
        e.at_most_one(self.begin_time.as_ref(), Enc::enc);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { duration: d.u64()?, begin_time: d.at_most_one(Dec::dec)? })
    }
}

impl AttrVal for RetentionSet4 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.bool(self.enable);
        // rs_duration<1>: a counted array of at most one.
        e.at_most_one(self.duration.as_ref(), |e, secs| e.u64(*secs));
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { enable: d.bool()?, duration: d.at_most_one(Dec::u64)? })
    }
}

impl AttrVal for ModeMasked4 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.value_to_set);
        e.u32(self.mask_bits);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { value_to_set: d.u32()?, mask_bits: d.u32()? })
    }
}

impl AttrVal for SecLabel4 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.lfs);
        e.u32(self.pi);
        e.opaque(&self.label);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { lfs: d.u32()?, pi: d.u32()?, label: d.opaque()? })
    }
}

impl AttrVal for ModeUmask4 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.mode);
        e.u32(self.umask);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { mode: d.u32()?, umask: d.u32()? })
    }
}

impl AttrVal for OpenArguments4 {
    fn enc<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.bitmap(&self.share_access);
        e.bitmap(&self.share_deny);
        e.bitmap(&self.share_access_want);
        e.bitmap(&self.open_claim);
        e.bitmap(&self.create_mode);
    }

    fn dec<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { share_access: d.bitmap()?, share_deny: d.bitmap()?, share_access_want: d.bitmap()?, open_claim: d.bitmap()?, create_mode: d.bitmap()? })
    }
}

// ---------------------------------------------------------------------------
// The attribute table
// ---------------------------------------------------------------------------

/// Defines the attribute-number constants and [`Attr4`] from one table, so
/// the number, the variant and its value type cannot disagree.
macro_rules! attributes {
    ($( $(#[$doc:meta])* $num:literal $konst:ident $variant:ident($ty:ty); )+) => {
        $(
            $(#[$doc])*
            pub const $konst: u32 = $num;
        )+

        /// One attribute and its value.
        ///
        /// The variants are in attribute-number order, which is the order
        /// their values take in an `fattr4`.
        #[derive(Debug, Clone, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum Attr4 {
            $(
                $(#[$doc])*
                $variant($ty),
            )+
        }

        impl Attr4 {
            /// The attribute's number.
            #[must_use]
            pub const fn number(&self) -> u32 {
                match self {
                    $( Self::$variant(_) => $num, )+
                }
            }

            /// The name of attribute `number` as the RFCs spell its
            /// constant, such as `FATTR4_SIZE`; `None` for a number no RFC
            /// assigns.
            #[must_use]
            pub const fn name(number: u32) -> Option<&'static str> {
                match number {
                    $( $num => Some(stringify!($konst)), )+
                    _ => None,
                }
            }

            fn encode_value<W: Write>(&self, e: &mut Enc<'_, W>) {
                match self {
                    $( Self::$variant(v) => AttrVal::enc(v, e), )+
                }
            }

            /// Decode attribute `number`'s value; `None` for a number this
            /// table does not list, whose encoding is therefore unknown.
            fn decode_value<R: Read>(number: u32, d: &mut Dec<'_, R>) -> onc_xdr::Result<Option<Self>> {
                Ok(Some(match number {
                    $( $num => Self::$variant(AttrVal::dec(d)?), )+
                    _ => return Ok(None),
                }))
            }
        }
    };
}

attributes! {
    /// Attributes the server supports for this object (attr 0).
    0 FATTR4_SUPPORTED_ATTRS SupportedAttrs(Vec<u32>);
    /// The object's type (attr 1).
    1 FATTR4_TYPE Type(NfsFtype4);
    /// When a filehandle may stop being valid: `FH4_*` bits (attr 2).
    2 FATTR4_FH_EXPIRE_TYPE FhExpireType(u32);
    /// A value that differs whenever the object has changed (attr 3).
    3 FATTR4_CHANGE Change(u64);
    /// Size in bytes (attr 4).
    4 FATTR4_SIZE Size(u64);
    /// The file system supports hard links (attr 5).
    5 FATTR4_LINK_SUPPORT LinkSupport(bool);
    /// The file system supports symbolic links (attr 6).
    6 FATTR4_SYMLINK_SUPPORT SymlinkSupport(bool);
    /// The object has named attributes (attr 7).
    7 FATTR4_NAMED_ATTR NamedAttr(bool);
    /// The file system the object is on (attr 8).
    8 FATTR4_FSID Fsid(Fsid4);
    /// Distinct filehandles always name distinct objects (attr 9).
    9 FATTR4_UNIQUE_HANDLES UniqueHandles(bool);
    /// Lease duration in seconds (attr 10).
    10 FATTR4_LEASE_TIME LeaseTime(u32);
    /// Why a READDIR entry's attributes could not be read (attr 11).
    11 FATTR4_RDATTR_ERROR RdattrError(u32);
    /// The access control list (attr 12).
    12 FATTR4_ACL Acl(Vec<NfsAce4>);
    /// Which ACE types the server supports: `ACL4_SUPPORT_*` bits (attr 13).
    13 FATTR4_ACLSUPPORT Aclsupport(u32);
    /// The file has changed since it was last archived (attr 14).
    14 FATTR4_ARCHIVE Archive(bool);
    /// The server lets clients set times (attr 15).
    15 FATTR4_CANSETTIME Cansettime(bool);
    /// Names differing only in case are the same name (attr 16).
    16 FATTR4_CASE_INSENSITIVE CaseInsensitive(bool);
    /// Names keep the case they were created with (attr 17).
    17 FATTR4_CASE_PRESERVING CasePreserving(bool);
    /// Only a privileged user may change a file's owner (attr 18).
    18 FATTR4_CHOWN_RESTRICTED ChownRestricted(bool);
    /// The object's filehandle (attr 19).
    19 FATTR4_FILEHANDLE Filehandle(Vec<u8>);
    /// A number identifying the object within its file system (attr 20).
    20 FATTR4_FILEID Fileid(u64);
    /// File slots available to this user (attr 21).
    21 FATTR4_FILES_AVAIL FilesAvail(u64);
    /// File slots free (attr 22).
    22 FATTR4_FILES_FREE FilesFree(u64);
    /// File slots in total (attr 23).
    23 FATTR4_FILES_TOTAL FilesTotal(u64);
    /// Where else the file system can be found (attr 24).
    24 FATTR4_FS_LOCATIONS FsLocations(Fs4Locations);
    /// The file is hidden (attr 25).
    25 FATTR4_HIDDEN Hidden(bool);
    /// Per-file-system attributes are the same for every object (attr 26).
    26 FATTR4_HOMOGENEOUS Homogeneous(bool);
    /// Largest file size the file system supports (attr 27).
    27 FATTR4_MAXFILESIZE Maxfilesize(u64);
    /// Most hard links one object may have (attr 28).
    28 FATTR4_MAXLINK Maxlink(u32);
    /// Longest name, in bytes (attr 29).
    29 FATTR4_MAXNAME Maxname(u32);
    /// Largest READ, in bytes (attr 30).
    30 FATTR4_MAXREAD Maxread(u64);
    /// Largest WRITE, in bytes (attr 31).
    31 FATTR4_MAXWRITE Maxwrite(u64);
    /// MIME type (attr 32).
    32 FATTR4_MIMETYPE Mimetype(String);
    /// Permission bits (attr 33).
    33 FATTR4_MODE Mode(u32);
    /// A name longer than `maxname` is refused, not truncated (attr 34).
    34 FATTR4_NO_TRUNC NoTrunc(bool);
    /// Number of hard links (attr 35).
    35 FATTR4_NUMLINKS Numlinks(u32);
    /// The owner, as `user@domain` or a numeric string (attr 36).
    36 FATTR4_OWNER Owner(String);
    /// The owning group, as `group@domain` or a numeric string (attr 37).
    37 FATTR4_OWNER_GROUP OwnerGroup(String);
    /// Bytes the user may still allocate before the hard limit (attr 38).
    38 FATTR4_QUOTA_AVAIL_HARD QuotaAvailHard(u64);
    /// Bytes the user may still allocate before the soft limit (attr 39).
    39 FATTR4_QUOTA_AVAIL_SOFT QuotaAvailSoft(u64);
    /// Bytes charged to the user's quota (attr 40).
    40 FATTR4_QUOTA_USED QuotaUsed(u64);
    /// Device numbers of a block or character device (attr 41).
    41 FATTR4_RAWDEV Rawdev(Specdata4);
    /// Bytes available to this user (attr 42).
    42 FATTR4_SPACE_AVAIL SpaceAvail(u64);
    /// Bytes free (attr 43).
    43 FATTR4_SPACE_FREE SpaceFree(u64);
    /// Bytes in total (attr 44).
    44 FATTR4_SPACE_TOTAL SpaceTotal(u64);
    /// Bytes the object occupies (attr 45).
    45 FATTR4_SPACE_USED SpaceUsed(u64);
    /// The file is a system file (attr 46).
    46 FATTR4_SYSTEM System(bool);
    /// When the object was last read (attr 47).
    47 FATTR4_TIME_ACCESS TimeAccess(NfsTime4);
    /// Set the access time; write-only (attr 48).
    48 FATTR4_TIME_ACCESS_SET TimeAccessSet(SetTime4);
    /// When the object was last backed up (attr 49).
    49 FATTR4_TIME_BACKUP TimeBackup(NfsTime4);
    /// When the object was created (attr 50).
    50 FATTR4_TIME_CREATE TimeCreate(NfsTime4);
    /// Smallest useful difference between two of the server's times
    /// (attr 51).
    51 FATTR4_TIME_DELTA TimeDelta(NfsTime4);
    /// When the object's attributes last changed (attr 52).
    52 FATTR4_TIME_METADATA TimeMetadata(NfsTime4);
    /// When the object's data last changed (attr 53).
    53 FATTR4_TIME_MODIFY TimeModify(NfsTime4);
    /// Set the modification time; write-only (attr 54).
    54 FATTR4_TIME_MODIFY_SET TimeModifySet(SetTime4);
    /// The file ID of the directory a file system is mounted on, where
    /// `fileid` is that of the file system's root (attr 55).
    55 FATTR4_MOUNTED_ON_FILEID MountedOnFileid(u64);
    /// How long the server may hold back a directory's own notifications
    /// (attr 56).
    56 FATTR4_DIR_NOTIF_DELAY DirNotifDelay(NfsTime4);
    /// How long the server may hold back notifications about a directory's
    /// entries (attr 57).
    57 FATTR4_DIRENT_NOTIF_DELAY DirentNotifDelay(NfsTime4);
    /// The discretionary ACL, with flags (attr 58).
    58 FATTR4_DACL Dacl(NfsAcl41);
    /// The system (audit and alarm) ACL, with flags (attr 59).
    59 FATTR4_SACL Sacl(NfsAcl41);
    /// What defines the server's change attribute (attr 60).
    60 FATTR4_CHANGE_POLICY ChangePolicy(ChangePolicy4);
    /// Where the file system's contents come from (attr 61).
    61 FATTR4_FS_STATUS FsStatus(Fs4Status);
    /// Layout types the file system supports (attr 62).
    62 FATTR4_FS_LAYOUT_TYPES FsLayoutTypes(Vec<LayoutType4>);
    /// A layout preference for a new file; write-only (attr 63).
    63 FATTR4_LAYOUT_HINT LayoutHint(LayoutHint4);
    /// Layout types available for this file (attr 64).
    64 FATTR4_LAYOUT_TYPES LayoutTypes(Vec<LayoutType4>);
    /// Preferred block size for layout I/O (attr 65).
    65 FATTR4_LAYOUT_BLKSIZE LayoutBlksize(u32);
    /// Preferred alignment for layout I/O (attr 66).
    66 FATTR4_LAYOUT_ALIGNMENT LayoutAlignment(u32);
    /// Where else the file system can be found, in detail (attr 67).
    67 FATTR4_FS_LOCATIONS_INFO FsLocationsInfo(FsLocationsInfo4);
    /// When to prefer a layout over the metadata server (attr 68).
    68 FATTR4_MDSTHRESHOLD Mdsthreshold(Vec<ThresholdItem4>);
    /// The retention period in force (attr 69).
    69 FATTR4_RETENTION_GET RetentionGet(RetentionGet4);
    /// Set the retention period; write-only (attr 70).
    70 FATTR4_RETENTION_SET RetentionSet(RetentionSet4);
    /// The event-based retention period (attr 71).
    71 FATTR4_RETENTEVT_GET RetentevtGet(RetentionGet4);
    /// Set the event-based retention period; write-only (attr 72).
    72 FATTR4_RETENTEVT_SET RetentevtSet(RetentionSet4);
    /// Administrative holds, one bit each (attr 73).
    73 FATTR4_RETENTION_HOLD RetentionHold(u64);
    /// Change selected mode bits; write-only (attr 74).
    74 FATTR4_MODE_SET_MASKED ModeSetMasked(ModeMasked4);
    /// Attributes that an `EXCLUSIVE4_1` create may set (attr 75).
    75 FATTR4_SUPPATTR_EXCLCREAT SuppattrExclcreat(Vec<u32>);
    /// What character sets names may use: `FSCHARSET_CAP4_*` bits (attr 76).
    76 FATTR4_FS_CHARSET_CAP FsCharsetCap(u32);
    /// Block size CLONE works in (attr 77).
    77 FATTR4_CLONE_BLKSIZE CloneBlksize(u32);
    /// Bytes that deleting the object would free (attr 78).
    78 FATTR4_SPACE_FREED SpaceFreed(u64);
    /// How the change attribute behaves (attr 79).
    79 FATTR4_CHANGE_ATTR_TYPE ChangeAttrType(ChangeAttrType4);
    /// The mandatory access control label (attr 80).
    80 FATTR4_SEC_LABEL SecLabel(SecLabel4);
    /// A mode and umask for a create; write-only (attr 81, RFC 8275).
    81 FATTR4_MODE_UMASK ModeUmask(ModeUmask4);
    /// The file system supports extended attributes (attr 82, RFC 8276).
    82 FATTR4_XATTR_SUPPORT XattrSupport(bool);
    /// The file's data is not on line and reading it will be slow
    /// (attr 83, RFC 9754).
    83 FATTR4_OFFLINE Offline(bool);
    /// The access time kept by the holder of a delegation
    /// (attr 84, RFC 9754).
    84 FATTR4_TIME_DELEG_ACCESS TimeDelegAccess(NfsTime4);
    /// The modification time kept by the holder of a delegation
    /// (attr 85, RFC 9754).
    85 FATTR4_TIME_DELEG_MODIFY TimeDelegModify(NfsTime4);
    /// What the server's OPEN supports (attr 86, RFC 9754).
    86 FATTR4_OPEN_ARGUMENTS OpenArguments(OpenArguments4);
}

// ---------------------------------------------------------------------------
// fattr4 and its bitmap
// ---------------------------------------------------------------------------

impl AttrRequest {
    /// A request for exactly the attributes numbered in `numbers`.
    #[must_use]
    pub fn of(numbers: &[u32]) -> Self {
        Self { words: bitmap_of(numbers) }
    }

    /// Whether attribute `number` is requested.
    #[must_use]
    pub fn contains(&self, number: u32) -> bool {
        bitmap_has(&self.words, number)
    }

    /// Add attribute `number`.
    #[must_use]
    pub fn with(mut self, number: u32) -> Self {
        let word = (number / 32) as usize;
        if self.words.len() <= word {
            self.words.resize(word + 1, 0);
        }
        if let Some(w) = self.words.get_mut(word) {
            *w |= 1 << (number % 32);
        }
        self
    }

    /// The attribute numbers requested, ascending.
    pub fn numbers(&self) -> impl Iterator<Item = u32> + '_ {
        bitmap_bits(&self.words)
    }
}

impl Fattr4 {
    /// The attribute set holding `attrs`.
    ///
    /// The values are laid out in attribute-number order whatever order they
    /// are given in. When an attribute is given twice, the last one wins.
    ///
    /// # Errors
    ///
    /// Returns `Error::ObjectTooLarge` when a value's length does not fit
    /// XDR's 32-bit count.
    pub fn from_attrs(attrs: impl IntoIterator<Item = Attr4>) -> onc_xdr::Result<Self> {
        let mut by_number = std::collections::BTreeMap::new();
        for attr in attrs {
            drop(by_number.insert(attr.number(), attr));
        }
        let numbers: Vec<u32> = by_number.keys().copied().collect();
        let attrvals = encode_to_vec(|e| {
            for attr in by_number.values() {
                attr.encode_value(e);
            }
        })?;
        Ok(Self { bitmap: AttrRequest::of(&numbers), attrvals })
    }

    /// Every attribute in the set, in attribute-number order.
    ///
    /// # Errors
    ///
    /// Returns `Error::InvalidEnumValue` carrying the attribute number when
    /// the bitmap names an attribute above 86, whose encoding is not known,
    /// and an I/O error when the values end early or bytes are left over.
    pub fn attrs(&self) -> onc_xdr::Result<Vec<Attr4>> {
        decode_exact(&self.attrvals, |d| {
            let mut out = Vec::new();
            for number in self.bitmap.numbers() {
                match Attr4::decode_value(number, d)? {
                    Some(attr) => out.push(attr),
                    None => return Err(onc_xdr::Error::InvalidEnumValue(number)),
                }
            }
            Ok(out)
        })
    }
}

/// The attributes a file listing uses, as plain options, with every other
/// attribute of the reply in [`other`](Self::other).
///
/// Decoding is lenient where [`Fattr4::attrs`] is strict: a reply that names
/// an attribute this crate does not know, or whose values end early, yields
/// the attributes before that point, and [`undecoded_from`](Self::undecoded_from)
/// says where it stopped.
#[derive(Debug, Clone, Default)]
pub struct Fattr4Decoded {
    /// File type (attr 1).
    pub ftype: Option<NfsFtype4>,
    /// Change attribute (attr 3).
    pub change: Option<u64>,
    /// Size in bytes (attr 4).
    pub size: Option<u64>,
    /// File system ID as (major, minor) (attr 8).
    pub fsid: Option<(u64, u64)>,
    /// Lease time in seconds (attr 10).
    pub lease_time: Option<u32>,
    /// The ACL (attr 12).
    pub acl: Option<Vec<NfsAce4>>,
    /// The filehandle (attr 19): requested per entry in READDIR so a listing
    /// carries each entry's handle and needs no LOOKUP.
    pub filehandle: Option<Vec<u8>>,
    /// File ID (attr 20).
    pub fileid: Option<u64>,
    /// Where else the file system can be found (attr 24).
    pub fs_locations: Option<Fs4Locations>,
    /// Largest READ, in bytes (attr 30).
    pub maxread: Option<u64>,
    /// Largest WRITE, in bytes (attr 31).
    pub maxwrite: Option<u64>,
    /// Permission bits (attr 33).
    pub mode: Option<u32>,
    /// Number of hard links (attr 35).
    pub numlinks: Option<u32>,
    /// Owner (attr 36).
    pub owner: Option<String>,
    /// Owning group (attr 37).
    pub owner_group: Option<String>,
    /// Device numbers as (major, minor) (attr 41).
    pub rawdev: Option<(u32, u32)>,
    /// Last access, as (seconds, nanoseconds) (attr 47).
    pub time_access: Option<(i64, u32)>,
    /// Last attribute change (attr 52).
    pub time_metadata: Option<(i64, u32)>,
    /// Last data change (attr 53).
    pub time_modify: Option<(i64, u32)>,
    /// Bytes available to this user (attr 42).
    pub space_avail: Option<u64>,
    /// Bytes free (attr 43).
    pub space_free: Option<u64>,
    /// Bytes in total (attr 44).
    pub space_total: Option<u64>,
    /// The mandatory access control label (attr 80).
    pub sec_label: Option<SecLabel4>,
    /// Every attribute of the reply that has no field above, in
    /// attribute-number order.
    pub other: Vec<Attr4>,
    /// The first attribute number that could not be decoded, when the reply
    /// named one this crate does not know or its values ended early.
    /// Everything before it is in the fields above.
    pub undecoded_from: Option<u32>,
}

impl Fattr4Decoded {
    /// Decode an attribute set, keeping what decodes.
    #[must_use]
    pub fn from_fattr(fattr: &Fattr4) -> Self {
        let mut out = Self::default();
        let mut input = fattr.attrvals.as_slice();
        let mut d = Dec::new(&mut input);
        for number in fattr.bitmap.numbers() {
            let Ok(Some(attr)) = Attr4::decode_value(number, &mut d) else {
                out.undecoded_from = Some(number);
                break;
            };
            out.set(attr);
        }
        out
    }

    fn set(&mut self, attr: Attr4) {
        match attr {
            Attr4::Type(v) => self.ftype = Some(v),
            Attr4::Change(v) => self.change = Some(v),
            Attr4::Size(v) => self.size = Some(v),
            Attr4::Fsid(v) => self.fsid = Some((v.major, v.minor)),
            Attr4::LeaseTime(v) => self.lease_time = Some(v),
            Attr4::Acl(v) => self.acl = Some(v),
            Attr4::Filehandle(v) => self.filehandle = Some(v),
            Attr4::Fileid(v) => self.fileid = Some(v),
            Attr4::FsLocations(v) => self.fs_locations = Some(v),
            Attr4::Maxread(v) => self.maxread = Some(v),
            Attr4::Maxwrite(v) => self.maxwrite = Some(v),
            Attr4::Mode(v) => self.mode = Some(v),
            Attr4::Numlinks(v) => self.numlinks = Some(v),
            Attr4::Owner(v) => self.owner = Some(v),
            Attr4::OwnerGroup(v) => self.owner_group = Some(v),
            Attr4::Rawdev(v) => self.rawdev = Some((v.specdata1, v.specdata2)),
            Attr4::TimeAccess(v) => self.time_access = Some(v.into()),
            Attr4::TimeMetadata(v) => self.time_metadata = Some(v.into()),
            Attr4::TimeModify(v) => self.time_modify = Some(v.into()),
            Attr4::SpaceAvail(v) => self.space_avail = Some(v),
            Attr4::SpaceFree(v) => self.space_free = Some(v),
            Attr4::SpaceTotal(v) => self.space_total = Some(v),
            Attr4::SecLabel(v) => self.sec_label = Some(v),
            other => self.other.push(other),
        }
    }

    /// The attribute numbered `number` among [`other`](Self::other).
    #[must_use]
    pub fn other_attr(&self, number: u32) -> Option<&Attr4> {
        self.other.iter().find(|a| a.number() == number)
    }

    /// Per-entry attribute error (`FATTR4_RDATTR_ERROR`, attr 11; RFC 7530
    /// sec. 16.24.4), when present in [`other`](Self::other).
    #[must_use]
    pub fn rdattr_error(&self) -> Option<Nfs4Status> {
        match self.other_attr(FATTR4_RDATTR_ERROR) {
            Some(Attr4::RdattrError(code)) => Some(Nfs4Status::from_u32(*code)),
            _ => None,
        }
    }

    /// The `mounted_on_fileid` attribute (attr 55), when present in
    /// [`other`](Self::other).
    #[must_use]
    pub fn mounted_on_fileid(&self) -> Option<u64> {
        match self.other_attr(FATTR4_MOUNTED_ON_FILEID) {
            Some(Attr4::MountedOnFileid(id)) => Some(*id),
            _ => None,
        }
    }

    /// Whether the object has named attributes (`FATTR4_NAMED_ATTR`, attr 7),
    /// when present in [`other`](Self::other).
    #[must_use]
    pub fn named_attr(&self) -> Option<bool> {
        match self.other_attr(FATTR4_NAMED_ATTR) {
            Some(Attr4::NamedAttr(has)) => Some(*has),
            _ => None,
        }
    }

    /// Whether the file system supports extended attributes
    /// (`FATTR4_XATTR_SUPPORT`, attr 82, RFC 8276), when present.
    #[must_use]
    pub fn xattr_support(&self) -> Option<bool> {
        match self.other_attr(FATTR4_XATTR_SUPPORT) {
            Some(Attr4::XattrSupport(sup)) => Some(*sup),
            _ => None,
        }
    }

    /// The `open_arguments` attribute (attr 86, RFC 9754), when present.
    #[must_use]
    pub fn open_arguments(&self) -> Option<&OpenArguments4> {
        match self.other_attr(FATTR4_OPEN_ARGUMENTS) {
            Some(Attr4::OpenArguments(args)) => Some(args),
            _ => None,
        }
    }

    /// True when the reply carried no attribute that decoded and hit no
    /// decode error.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ftype.is_none()
            && self.change.is_none()
            && self.size.is_none()
            && self.fsid.is_none()
            && self.lease_time.is_none()
            && self.acl.is_none()
            && self.filehandle.is_none()
            && self.fileid.is_none()
            && self.fs_locations.is_none()
            && self.maxread.is_none()
            && self.maxwrite.is_none()
            && self.mode.is_none()
            && self.numlinks.is_none()
            && self.owner.is_none()
            && self.owner_group.is_none()
            && self.rawdev.is_none()
            && self.time_access.is_none()
            && self.time_metadata.is_none()
            && self.time_modify.is_none()
            && self.space_avail.is_none()
            && self.space_free.is_none()
            && self.space_total.is_none()
            && self.sec_label.is_none()
            && self.other.is_empty()
            && self.undecoded_from.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitmaps_address_bits_across_words() {
        assert_eq!(bitmap_of(&[]), Vec::<u32>::new());
        assert_eq!(bitmap_of(&[0, 31]), [0x8000_0001]);
        assert_eq!(bitmap_of(&[33, 80]), [0, 2, 1 << 16]);
        assert_eq!(bitmap_bits(&[0x8000_0001, 0, 1 << 16]).collect::<Vec<_>>(), [0, 31, 80]);
        assert!(bitmap_has(&[0, 2], 33));
        assert!(!bitmap_has(&[0, 2], 34));
        assert!(!bitmap_has(&[0, 2], 500));
    }

    #[test]
    fn attr_request_builders_agree_with_the_bitmap_helpers() {
        let req = AttrRequest::of(&[FATTR4_TYPE, FATTR4_MODE, FATTR4_SEC_LABEL]);
        assert_eq!(req.words, [1 << 1, 1 << 1, 1 << 16]);
        assert!(req.contains(FATTR4_MODE));
        assert!(!req.contains(FATTR4_SIZE));
        assert_eq!(req.clone().with(FATTR4_SIZE).numbers().collect::<Vec<_>>(), [1, 4, 33, 80]);
        assert_eq!(AttrRequest::empty().with(FATTR4_OPEN_ARGUMENTS).words, [0, 0, 1 << 22]);
    }

    #[test]
    fn from_attrs_orders_values_by_attribute_number() {
        // Given out of order; mode (33) must follow size (4) on the wire.
        let fattr = Fattr4::from_attrs([Attr4::Mode(0o644), Attr4::Size(7)]).unwrap();
        assert_eq!(fattr.bitmap.words, [1 << 4, 1 << 1]);
        assert_eq!(fattr.attrvals, [0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0x01, 0xA4]);
        assert_eq!(fattr.attrs().unwrap(), [Attr4::Size(7), Attr4::Mode(0o644)]);
    }

    #[test]
    fn a_repeated_attribute_keeps_the_last_value() {
        let fattr = Fattr4::from_attrs([Attr4::Mode(0o600), Attr4::Mode(0o644)]).unwrap();
        assert_eq!(fattr.attrs().unwrap(), [Attr4::Mode(0o644)]);
    }

    #[test]
    fn strict_decode_refuses_what_it_cannot_size() {
        // Attribute 87 does not exist.
        let unknown = Fattr4 { bitmap: AttrRequest::of(&[87]), attrvals: vec![0; 4] };
        assert!(matches!(unknown.attrs(), Err(onc_xdr::Error::InvalidEnumValue(87))));
        // Bytes left over after the last attribute.
        let extra = Fattr4 { bitmap: AttrRequest::of(&[FATTR4_MODE]), attrvals: vec![0; 8] };
        assert!(extra.attrs().is_err());
        // Values that end early.
        let short = Fattr4 { bitmap: AttrRequest::of(&[FATTR4_SIZE]), attrvals: vec![0; 4] };
        assert!(short.attrs().is_err());
    }

    #[test]
    fn lenient_decode_keeps_what_came_before_the_problem() {
        let mut vals = 9u64.to_be_bytes().to_vec(); // size
        vals.extend_from_slice(&0o755u32.to_be_bytes()); // mode
        vals.extend_from_slice(&[1, 2, 3, 4]); // attribute 87, unknown
        let fattr = Fattr4 { bitmap: AttrRequest::of(&[FATTR4_SIZE, FATTR4_MODE, 87]), attrvals: vals };
        let d = Fattr4Decoded::from_fattr(&fattr);
        assert_eq!(d.size, Some(9));
        assert_eq!(d.mode, Some(0o755));
        assert_eq!(d.undecoded_from, Some(87));
        assert!(!d.is_empty());
    }

    /// The decoder used to give up at `supported_attrs`, the first attribute
    /// of any full GETATTR, because it could not size a bitmap.
    #[test]
    fn supported_attrs_no_longer_stops_the_decoder() {
        let fattr = Fattr4::from_attrs([Attr4::SupportedAttrs(vec![0xFFFF_FFFF, 0x00FF_FFFF]), Attr4::Type(NfsFtype4::Dir), Attr4::Fileid(42), Attr4::Owner("root".to_owned())]).unwrap();
        let d = Fattr4Decoded::from_fattr(&fattr);
        assert_eq!(d.ftype, Some(NfsFtype4::Dir));
        assert_eq!(d.fileid, Some(42));
        assert_eq!(d.owner.as_deref(), Some("root"));
        assert_eq!(d.undecoded_from, None);
        assert_eq!(d.other_attr(FATTR4_SUPPORTED_ATTRS), Some(&Attr4::SupportedAttrs(vec![0xFFFF_FFFF, 0x00FF_FFFF])));
    }

    #[test]
    fn every_attribute_round_trips() {
        let t = NfsTime4::new(1_700_000_000, 5);
        let ace = NfsAce4 { ace_type: 0, flag: 0, access_mask: 0x1F, who: "OWNER@".to_owned() };
        let path = Fs4Pathname(vec!["a".to_owned(), "bc".to_owned()]);
        let all = vec![
            Attr4::SupportedAttrs(vec![1, 2, 3]),
            Attr4::Type(NfsFtype4::Reg),
            Attr4::FhExpireType(2),
            Attr4::Change(3),
            Attr4::Size(4),
            Attr4::LinkSupport(true),
            Attr4::SymlinkSupport(false),
            Attr4::NamedAttr(true),
            Attr4::Fsid(Fsid4 { major: 8, minor: 9 }),
            Attr4::UniqueHandles(true),
            Attr4::LeaseTime(90),
            Attr4::RdattrError(13),
            Attr4::Acl(vec![ace.clone()]),
            Attr4::Aclsupport(3),
            Attr4::Archive(true),
            Attr4::Cansettime(true),
            Attr4::CaseInsensitive(false),
            Attr4::CasePreserving(true),
            Attr4::ChownRestricted(true),
            Attr4::Filehandle(vec![1, 2, 3]),
            Attr4::Fileid(20),
            Attr4::FilesAvail(21),
            Attr4::FilesFree(22),
            Attr4::FilesTotal(23),
            Attr4::FsLocations(Fs4Locations { fs_root: path.clone(), locations: vec![Fs4Location { servers: vec!["s1".to_owned()], rootpath: path.clone() }] }),
            Attr4::Hidden(false),
            Attr4::Homogeneous(true),
            Attr4::Maxfilesize(27),
            Attr4::Maxlink(28),
            Attr4::Maxname(255),
            Attr4::Maxread(30),
            Attr4::Maxwrite(31),
            Attr4::Mimetype("text/plain".to_owned()),
            Attr4::Mode(0o755),
            Attr4::NoTrunc(true),
            Attr4::Numlinks(2),
            Attr4::Owner("root".to_owned()),
            Attr4::OwnerGroup("wheel".to_owned()),
            Attr4::QuotaAvailHard(38),
            Attr4::QuotaAvailSoft(39),
            Attr4::QuotaUsed(40),
            Attr4::Rawdev(Specdata4 { specdata1: 8, specdata2: 1 }),
            Attr4::SpaceAvail(42),
            Attr4::SpaceFree(43),
            Attr4::SpaceTotal(44),
            Attr4::SpaceUsed(45),
            Attr4::System(false),
            Attr4::TimeAccess(t),
            Attr4::TimeAccessSet(SetTime4::ClientTime(t)),
            Attr4::TimeBackup(t),
            Attr4::TimeCreate(t),
            Attr4::TimeDelta(NfsTime4::new(0, 1)),
            Attr4::TimeMetadata(t),
            Attr4::TimeModify(t),
            Attr4::TimeModifySet(SetTime4::ServerTime),
            Attr4::MountedOnFileid(55),
            Attr4::DirNotifDelay(t),
            Attr4::DirentNotifDelay(t),
            Attr4::Dacl(NfsAcl41 { flag: 1, aces: vec![ace.clone()] }),
            Attr4::Sacl(NfsAcl41 { flag: 0, aces: vec![] }),
            Attr4::ChangePolicy(ChangePolicy4 { major: 1, minor: 2 }),
            Attr4::FsStatus(Fs4Status { absent: false, status_type: 4, source: "src".to_owned(), current: "cur".to_owned(), age: -1, version: t }),
            Attr4::FsLayoutTypes(vec![LayoutType4::NfsV41Files, LayoutType4::FlexFiles]),
            Attr4::LayoutHint(LayoutHint4 { layout_type: LayoutType4::NfsV41Files, body: vec![1, 2, 3, 4, 5] }),
            Attr4::LayoutTypes(vec![LayoutType4::Scsi]),
            Attr4::LayoutBlksize(4096),
            Attr4::LayoutAlignment(512),
            Attr4::FsLocationsInfo(FsLocationsInfo4 { flags: 1, valid_for: 60, fs_root: path.clone(), items: vec![FsLocationsItem4 { entries: vec![FsLocationsServer4 { currency: -1, info: vec![1; 12], server: "s2".to_owned() }], rootpath: path }] }),
            Attr4::Mdsthreshold(vec![ThresholdItem4 { layout_type: LayoutType4::NfsV41Files, hintset: vec![0b101], hintlist: [16u64.to_be_bytes(), 32u64.to_be_bytes()].concat() }]),
            Attr4::RetentionGet(RetentionGet4 { duration: 10, begin_time: Some(t) }),
            Attr4::RetentionSet(RetentionSet4 { enable: true, duration: Some(10) }),
            Attr4::RetentevtGet(RetentionGet4 { duration: u64::MAX, begin_time: None }),
            Attr4::RetentevtSet(RetentionSet4 { enable: false, duration: None }),
            Attr4::RetentionHold(1),
            Attr4::ModeSetMasked(ModeMasked4 { value_to_set: 0o600, mask_bits: 0o700 }),
            Attr4::SuppattrExclcreat(vec![0, 2]),
            Attr4::FsCharsetCap(2),
            Attr4::CloneBlksize(4096),
            Attr4::SpaceFreed(78),
            Attr4::ChangeAttrType(ChangeAttrType4::VersionCounter),
            Attr4::SecLabel(SecLabel4 { lfs: 0, pi: 0, label: b"system_u:object_r:nfs_t:s0".to_vec() }),
            Attr4::ModeUmask(ModeUmask4 { mode: 0o666, umask: 0o022 }),
            Attr4::XattrSupport(true),
            Attr4::Offline(false),
            Attr4::TimeDelegAccess(t),
            Attr4::TimeDelegModify(t),
            Attr4::OpenArguments(OpenArguments4 { share_access: vec![0b1110], share_deny: vec![0b1111], share_access_want: vec![1 << 20], open_claim: vec![0b1_0001], create_mode: vec![0b1011] }),
        ];
        assert_eq!(all.len(), 87, "one of each attribute 0 through 86");
        for (i, attr) in all.iter().enumerate() {
            assert_eq!(attr.number() as usize, i, "{attr:?}");
            assert!(Attr4::name(attr.number()).is_some());
        }
        assert_eq!(Attr4::name(87), None);

        // Singly, and all at once.
        for attr in &all {
            let fattr = Fattr4::from_attrs([attr.clone()]).unwrap();
            assert_eq!(fattr.attrvals.len() % 4, 0, "{attr:?}");
            assert_eq!(fattr.attrs().unwrap(), std::slice::from_ref(attr), "{attr:?}");
        }
        let fattr = Fattr4::from_attrs(all.clone()).unwrap();
        assert_eq!(fattr.bitmap.words, [0xFFFF_FFFF, 0xFFFF_FFFF, 0x007F_FFFF]);
        assert_eq!(fattr.attrs().unwrap(), all);

        // The lenient view sees all of them too.
        let d = Fattr4Decoded::from_fattr(&fattr);
        assert_eq!(d.undecoded_from, None);
        assert_eq!(d.other.len(), 87 - 23);
    }

    #[test]
    fn thresholds_decode_by_their_hint_bits() {
        let item = ThresholdItem4 { layout_type: LayoutType4::NfsV41Files, hintset: vec![0b1010], hintlist: [7u64.to_be_bytes(), 9u64.to_be_bytes()].concat() };
        assert_eq!(item.thresholds().unwrap(), Thresholds4 { read_size: None, write_size: Some(7), read_iosize: None, write_iosize: Some(9) });
        let bad = ThresholdItem4 { hintset: vec![1 << 4], ..item.clone() };
        assert!(bad.thresholds().is_err());
        let short = ThresholdItem4 { hintlist: vec![0; 8], ..item };
        assert!(short.thresholds().is_err());
    }
}
