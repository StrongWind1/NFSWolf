//! NFSv4.2 supporting types -- [RFC 7862] and its extensions.
//!
//! Types used by the v4.2 operations (ops 59-71) and by the extended
//! attribute operations [RFC 8276] added (ops 72-75). The operations
//! themselves are `ArgOp` / `ResOpData` variants in [`super::wire`].
//!
//! [RFC 7862]: https://www.rfc-editor.org/rfc/rfc7862
//! [RFC 8276]: https://www.rfc-editor.org/rfc/rfc8276

use std::io::{Read, Write};

use crate::wire::{Netaddr4, StableHow4, Stateid4, Verifier4};
use crate::wire_v41::DeviceId4;
use crate::xdr::{Dec, Enc, XdrDecode, XdrEncode, impl_pack, impl_unpack};

// ---------------------------------------------------------------------------
// Network locations (RFC 7862 sec. 4.7)
// ---------------------------------------------------------------------------

/// Where a server can be reached for a server-to-server copy (`netloc4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Netloc4 {
    /// A DNS name (`NL4_NAME`, 1).
    Name(String),
    /// A URL (`NL4_URL`, 2).
    Url(String),
    /// A transport address (`NL4_NETADDR`, 3).
    Netaddr(Netaddr4),
}

impl XdrEncode for Netloc4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        match self {
            Self::Name(s) => {
                e.u32(1);
                e.string(s);
            },
            Self::Url(s) => {
                e.u32(2);
                e.string(s);
            },
            Self::Netaddr(a) => {
                e.u32(3);
                e.enc(a);
            },
        }
    }
}

impl XdrDecode for Netloc4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        match d.u32()? {
            1 => Ok(Self::Name(d.string()?)),
            2 => Ok(Self::Url(d.string()?)),
            3 => Ok(Self::Netaddr(d.dec()?)),
            other => Err(onc_xdr::Error::InvalidEnumValue(other)),
        }
    }
}

impl_pack!(Netloc4);
impl_unpack!(Netloc4);

// ---------------------------------------------------------------------------
// Sparse files (RFC 7862 sec. 6, 15.10, 15.11)
// ---------------------------------------------------------------------------

/// What a byte range holds (`data_content4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DataContent4 {
    /// Data (`NFS4_CONTENT_DATA`, 0).
    Data,
    /// A hole: a range that reads as zeros and has no storage
    /// (`NFS4_CONTENT_HOLE`, 1).
    Hole,
    /// A content type the RFC does not define, sent as given.
    Other(u32),
}

impl DataContent4 {
    /// Decode the wire value.
    #[must_use]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::Data,
            1 => Self::Hole,
            other => Self::Other(other),
        }
    }

    /// The wire value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::Data => 0,
            Self::Hole => 1,
            Self::Other(v) => v,
        }
    }
}

/// One segment of a `READ_PLUS` reply (`read_plus_content`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadPlusContent {
    /// Bytes of the file (`data4`).
    Data {
        /// File offset of the first byte.
        offset: u64,
        /// The bytes.
        data: Vec<u8>,
    },
    /// A hole (`data_info4`).
    Hole {
        /// File offset where the hole starts.
        offset: u64,
        /// Length of the hole, in bytes.
        length: u64,
    },
    /// A content type the RFC does not define. Its arm is void, so nothing
    /// follows the discriminant.
    Other(u32),
}

impl ReadPlusContent {
    /// File offset just past this segment, or `None` for a segment with no
    /// extent.
    #[must_use]
    pub fn end(&self) -> Option<u64> {
        match self {
            Self::Data { offset, data } => offset.checked_add(data.len() as u64),
            Self::Hole { offset, length } => offset.checked_add(*length),
            Self::Other(_) => None,
        }
    }
}

impl XdrDecode for ReadPlusContent {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        match d.u32()? {
            0 => Ok(Self::Data { offset: d.u64()?, data: d.opaque()? }),
            1 => Ok(Self::Hole { offset: d.u64()?, length: d.u64()? }),
            other => Ok(Self::Other(other)),
        }
    }
}

// ---------------------------------------------------------------------------
// Server-side copy (RFC 7862 sec. 4, 15.2)
// ---------------------------------------------------------------------------

/// What a write-like operation did (`write_response4`), returned by `COPY`
/// and `WRITE_SAME` and delivered by `CB_OFFLOAD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteResponse4 {
    /// Set when the operation continues in the background: the stateid that
    /// `OFFLOAD_STATUS`, `OFFLOAD_CANCEL` and `CB_OFFLOAD` identify it by.
    pub callback_id: Option<Stateid4>,
    /// Bytes written so far.
    pub count: u64,
    /// How durably they were written.
    pub committed: StableHow4,
    /// The write verifier, which changes when the server loses unstable data.
    pub writeverf: Verifier4,
}

impl XdrDecode for WriteResponse4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        // wr_callback_id<1>: a counted array of at most one stateid.
        let callback_id = d.at_most_one(Dec::stateid)?;
        let count = d.u64()?;
        let committed = StableHow4::from_u32(d.u32()?);
        let writeverf = d.fixed()?;
        Ok(Self { callback_id, count, committed, writeverf })
    }
}

impl_unpack!(WriteResponse4);

// ---------------------------------------------------------------------------
// Inter-server copy RPCSEC_GSSv3 structured privileges (RFC 7862 sec. 4.9.1.1)
// ---------------------------------------------------------------------------

/// `copy_from_auth_priv`: structured privilege data presented to the source
/// server to authorize an inter-server copy (RFC 7862 sec. 4.9.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyFromAuthPriv {
    /// Random shared secret generated by the client (`cfap_shared_secret`).
    pub shared_secret: Vec<u8>,
    /// Destination server that will read from the source (`cfap_destination`).
    pub destination: Netloc4,
    /// NFSv4 user name the client principal maps to (`cfap_username`).
    pub username: String,
}

impl XdrEncode for CopyFromAuthPriv {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.opaque(&self.shared_secret);
        e.enc(&self.destination);
        e.string(&self.username);
    }
}

impl XdrDecode for CopyFromAuthPriv {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { shared_secret: d.opaque()?, destination: d.dec()?, username: d.string()? })
    }
}

/// `copy_to_auth_priv`: structured privilege data presented to the destination
/// server to authorize reading from the source server (RFC 7862 sec. 4.9.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyToAuthPriv {
    /// Same random shared secret given to the source (`ctap_shared_secret`).
    pub shared_secret: Vec<u8>,
    /// Source server locations returned by `COPY_NOTIFY` (`ctap_source`).
    pub source: Vec<Netloc4>,
    /// NFSv4 user name the client principal maps to (`ctap_username`).
    pub username: String,
}

impl XdrEncode for CopyToAuthPriv {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.opaque(&self.shared_secret);
        e.enc_list(&self.source);
        e.string(&self.username);
    }
}

impl XdrDecode for CopyToAuthPriv {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { shared_secret: d.opaque()?, source: d.dec_list()?, username: d.string()? })
    }
}

/// `copy_confirm_auth_priv`: structured privilege data presented by the
/// destination server to the source server to prove authorization (RFC 7862
/// sec. 4.9.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyConfirmAuthPriv {
    /// `GSS_GetMIC()` over `cfap_shared_secret` (`ccap_shared_secret_mic`).
    pub shared_secret_mic: Vec<u8>,
    /// NFSv4 user name (`ccap_username`).
    pub username: String,
}

impl XdrEncode for CopyConfirmAuthPriv {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.opaque(&self.shared_secret_mic);
        e.string(&self.username);
    }
}

impl XdrDecode for CopyConfirmAuthPriv {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { shared_secret_mic: d.opaque()?, username: d.string()? })
    }
}

impl_pack!(CopyFromAuthPriv, CopyToAuthPriv, CopyConfirmAuthPriv);
impl_unpack!(CopyFromAuthPriv, CopyToAuthPriv, CopyConfirmAuthPriv);

/// How a copy was, or must be, carried out (`copy_requirements4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyRequirements4 {
    /// The bytes are copied in order, so a partial count is a prefix.
    pub consecutive: bool,
    /// The copy finished before the reply was sent.
    pub synchronous: bool,
}

impl XdrDecode for CopyRequirements4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { consecutive: d.bool()?, synchronous: d.bool()? })
    }
}

// ---------------------------------------------------------------------------
// IO_ADVISE hints (RFC 7862 sec. 15.5). Each is a bit number in the hint
// bitmap, not a mask.
// ---------------------------------------------------------------------------

/// No advice.
pub const IO_ADVISE4_NORMAL: u32 = 0;
/// Access will run from lower offsets to higher ones.
pub const IO_ADVISE4_SEQUENTIAL: u32 = 1;
/// Access will run from higher offsets to lower ones.
pub const IO_ADVISE4_SEQUENTIAL_BACKWARDS: u32 = 2;
/// Access will be in no particular order.
pub const IO_ADVISE4_RANDOM: u32 = 3;
/// The range will be accessed soon.
pub const IO_ADVISE4_WILLNEED: u32 = 4;
/// The range will be accessed soon, if that is cheap to prepare for.
pub const IO_ADVISE4_WILLNEED_OPPORTUNISTIC: u32 = 5;
/// The range will not be accessed soon.
pub const IO_ADVISE4_DONTNEED: u32 = 6;
/// The range will be accessed once.
pub const IO_ADVISE4_NOREUSE: u32 = 7;
/// The range will be read.
pub const IO_ADVISE4_READ: u32 = 8;
/// The range will be written.
pub const IO_ADVISE4_WRITE: u32 = 9;
/// The range remains important / was recently accessed in the client's local
/// cache (RFC 7862 sec. 15.5.3 & 15.5.5).
pub const IO_ADVISE4_INIT_PROXIMITY: u32 = 10;

/// A bitmap with the given `IO_ADVISE4_*` hints set.
#[must_use]
pub fn io_advise_hints(hints: &[u32]) -> Vec<u32> {
    crate::attr::bitmap_of(hints)
}

// ---------------------------------------------------------------------------
// Layout error and statistics reporting (RFC 7862 sec. 15.6, 15.7)
// ---------------------------------------------------------------------------

/// An error a data server returned (`device_error4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceError4 {
    /// The device the error came from.
    pub deviceid: DeviceId4,
    /// The NFS status it returned.
    pub status: u32,
    /// The operation that failed.
    pub opnum: u32,
}

impl XdrEncode for DeviceError4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.fixed(&self.deviceid);
        e.u32(self.status);
        e.u32(self.opnum);
    }
}

impl XdrDecode for DeviceError4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { deviceid: d.fixed()?, status: d.u32()?, opnum: d.u32()? })
    }
}

/// An I/O tally (`io_info4`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IoInfo4 {
    /// Number of requests.
    pub count: u64,
    /// Number of bytes.
    pub bytes: u64,
}

impl XdrEncode for IoInfo4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u64(self.count);
        e.u64(self.bytes);
    }
}

impl XdrDecode for IoInfo4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { count: d.u64()?, bytes: d.u64()? })
    }
}

impl_pack!(IoInfo4);
impl_unpack!(IoInfo4);

// ---------------------------------------------------------------------------
// Application data blocks (RFC 7862 sec. 8, 15.12)
// ---------------------------------------------------------------------------

/// A pattern to write repeatedly (`app_data_block4`), the argument of
/// `WRITE_SAME`.
///
/// The file range is `block_count` blocks of `block_size` bytes starting at
/// `offset`. Each block gets `pattern` at `reloff_pattern` (unless
/// `reloff_pattern == u64::MAX`, which disables the pattern; RFC 7862
/// sec. 8.1.1) and, when `reloff_blocknum` is not `u64::MAX`, its own block
/// number (counting from `block_num`) at `reloff_blocknum`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppDataBlock4 {
    /// File offset of the first block.
    pub offset: u64,
    /// Size of each block, in bytes.
    pub block_size: u64,
    /// Number of blocks.
    pub block_count: u64,
    /// Offset within a block of the block number.
    pub reloff_blocknum: u64,
    /// Number of the first block.
    pub block_num: u32,
    /// Offset within a block of the pattern.
    pub reloff_pattern: u64,
    /// The pattern.
    pub pattern: Vec<u8>,
}

impl XdrEncode for AppDataBlock4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u64(self.offset);
        e.u64(self.block_size);
        e.u64(self.block_count);
        e.u64(self.reloff_blocknum);
        e.u32(self.block_num);
        e.u64(self.reloff_pattern);
        e.opaque(&self.pattern);
    }
}

// ---------------------------------------------------------------------------
// Change attribute behaviour (RFC 7862 sec. 12.2.3)
// ---------------------------------------------------------------------------

/// How a server's change attribute behaves (`change_attr_type4`), the value
/// of the `change_attr_type` attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChangeAttrType4 {
    /// It only ever grows (`NFS4_CHANGE_TYPE_IS_MONOTONIC_INCR`, 0).
    MonotonicIncr,
    /// It grows by one per change (`NFS4_CHANGE_TYPE_IS_VERSION_COUNTER`, 1).
    VersionCounter,
    /// It grows by one per change, unless pNFS data servers are written
    /// (`NFS4_CHANGE_TYPE_IS_VERSION_COUNTER_NOPNFS`, 2).
    VersionCounterNoPnfs,
    /// It is the metadata time (`NFS4_CHANGE_TYPE_IS_TIME_METADATA`, 3).
    TimeMetadata,
    /// Nothing can be assumed (`NFS4_CHANGE_TYPE_IS_UNDEFINED`, 4).
    Undefined,
    /// A value the RFC does not define.
    Other(u32),
}

impl ChangeAttrType4 {
    /// Decode the wire value.
    #[must_use]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::MonotonicIncr,
            1 => Self::VersionCounter,
            2 => Self::VersionCounterNoPnfs,
            3 => Self::TimeMetadata,
            4 => Self::Undefined,
            other => Self::Other(other),
        }
    }

    /// The wire value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::MonotonicIncr => 0,
            Self::VersionCounter => 1,
            Self::VersionCounterNoPnfs => 2,
            Self::TimeMetadata => 3,
            Self::Undefined => 4,
            Self::Other(v) => v,
        }
    }
}

// ---------------------------------------------------------------------------
// Extended attributes (RFC 8276)
// ---------------------------------------------------------------------------

/// Whether `SETXATTR` may create or replace (`setxattr_option4`, RFC 8276
/// sec. 8.4.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SetxattrOption4 {
    /// Create the attribute or replace its value (`SETXATTR4_EITHER`, 0).
    Either,
    /// Fail with `NFS4ERR_EXIST` if it exists (`SETXATTR4_CREATE`, 1).
    Create,
    /// Fail with `NFS4ERR_NOXATTR` if it does not exist
    /// (`SETXATTR4_REPLACE`, 2).
    Replace,
    /// A value the RFC does not define, sent as given.
    Other(u32),
}

impl SetxattrOption4 {
    /// The wire value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::Either => 0,
            Self::Create => 1,
            Self::Replace => 2,
            Self::Other(v) => v,
        }
    }
}

/// `ACCESS` bit: read an extended attribute's value (RFC 8276 sec. 8.5).
pub const ACCESS4_XAREAD: u32 = 0x0000_0040;
/// `ACCESS` bit: set or remove an extended attribute.
pub const ACCESS4_XAWRITE: u32 = 0x0000_0080;
/// `ACCESS` bit: list extended attribute names.
pub const ACCESS4_XALIST: u32 = 0x0000_0100;

#[cfg(test)]
mod tests {
    use onc_xdr::{Pack, Unpack};

    use super::*;

    #[test]
    fn netloc_round_trips_every_arm() {
        for loc in [Netloc4::Name("server.example.com".to_owned()), Netloc4::Url("nfs://server.example.com/".to_owned()), Netloc4::Netaddr(Netaddr4 { netid: "tcp".to_owned(), addr: "192.0.2.1.8.1".to_owned() })] {
            let mut buf = Vec::new();
            assert_eq!(loc.pack(&mut buf).unwrap(), buf.len());
            assert_eq!(loc.packed_size(), buf.len());
            let (back, n) = Netloc4::unpack(&mut &buf[..]).unwrap();
            assert_eq!(back, loc);
            assert_eq!(n, buf.len());
        }
        assert!(Netloc4::unpack(&mut &[0, 0, 0, 9][..]).is_err());
    }

    #[test]
    fn read_plus_segment_ends() {
        assert_eq!(ReadPlusContent::Data { offset: 10, data: vec![0; 5] }.end(), Some(15));
        assert_eq!(ReadPlusContent::Hole { offset: 10, length: 90 }.end(), Some(100));
        assert_eq!(ReadPlusContent::Hole { offset: u64::MAX, length: 2 }.end(), None);
        assert_eq!(ReadPlusContent::Other(7).end(), None);
    }

    #[test]
    fn write_response_takes_at_most_one_callback_id() {
        // Count 0: no callback id.
        let mut wire = vec![0, 0, 0, 0];
        wire.extend_from_slice(&5u64.to_be_bytes());
        wire.extend_from_slice(&2u32.to_be_bytes());
        wire.extend_from_slice(&[9; 8]);
        let (r, n) = WriteResponse4::unpack(&mut &wire[..]).unwrap();
        assert_eq!(n, wire.len());
        assert_eq!(r, WriteResponse4 { callback_id: None, count: 5, committed: StableHow4::FileSync, writeverf: [9; 8] });
    }

    #[test]
    fn io_advise_hints_are_bit_numbers() {
        assert_eq!(io_advise_hints(&[IO_ADVISE4_SEQUENTIAL, IO_ADVISE4_WILLNEED]), [0b1_0010]);
        assert_eq!(io_advise_hints(&[]), [0u32; 0]);
    }
}
