//! The block volume layout (`LAYOUT4_BLOCK_VOLUME`, [RFC 5663]).
//!
//! A block layout maps byte ranges of a file to extents on block devices the
//! client reaches itself, over SAN transports outside NFS. The layout
//! ([`BlockLayout4`]) is a list of extents; the device address
//! ([`BlockDeviceAddr4`]) describes a logical volume built from disks, each
//! identified by a signature the client looks for on its own devices.
//!
//! [RFC 5663]: https://www.rfc-editor.org/rfc/rfc5663

use std::io::{Read, Write};

use crate::pnfs::body_codec;
use crate::wire_v41::DeviceId4;
use crate::xdr::{Dec, Enc, XdrDecode, XdrEncode};

/// Most components in one disk signature (`PNFS_BLOCK_MAX_SIG_COMP`, RFC 5663 sec. 2.2.1).
pub const PNFS_BLOCK_MAX_SIG_COMP: usize = 16;
/// Volume type: simple disk (`PNFS_BLOCK_VOLUME_SIMPLE`, RFC 5663 sec. 2.2.2).
pub const PNFS_BLOCK_VOLUME_SIMPLE: u32 = 0;
/// Volume type: slice of another volume (`PNFS_BLOCK_VOLUME_SLICE`, RFC 5663 sec. 2.2.2).
pub const PNFS_BLOCK_VOLUME_SLICE: u32 = 1;
/// Volume type: concatenation of volumes (`PNFS_BLOCK_VOLUME_CONCAT`, RFC 5663 sec. 2.2.2).
pub const PNFS_BLOCK_VOLUME_CONCAT: u32 = 2;
/// Volume type: striped across volumes (`PNFS_BLOCK_VOLUME_STRIPE`, RFC 5663 sec. 2.2.2).
pub const PNFS_BLOCK_VOLUME_STRIPE: u32 = 3;
/// Sentinel `maximum_io_time` indicating no bound on client I/O duration
/// (`pnfs_block_layouthint4`, RFC 5663 sec. 2.3.4).
pub const BLH_MAXIMUM_IO_TIME_UNBOUNDED: u64 = u64::MAX;
/// GPT partition type GUID identifying pNFS block storage partitions
/// (RFC 6688 sec. 3).
pub const PNFS_BLOCK_GPT_PARTITION_GUID: &str = "e5b72a69-23e5-4b4d-b176-16532674fc34";
/// Mixed-endian on-disk GPT bytes for [`PNFS_BLOCK_GPT_PARTITION_GUID`]
/// (UEFI GPT layout: little-endian `time_low`, `time_mid`, `time_hi`, big-endian
/// `clock_seq` and `node`; RFC 6688 sec. 3).
pub const PNFS_BLOCK_GPT_PARTITION_GUID_BYTES: [u8; 16] = [0x69, 0x2a, 0xb7, 0xe5, 0xe5, 0x23, 0x4d, 0x4b, 0xb1, 0x76, 0x16, 0x53, 0x26, 0x74, 0xfc, 0x34];

/// One piece of a disk signature (`pnfs_block_sig_component4`): bytes
/// expected at an offset on the disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockSigComponent4 {
    /// Byte offset on the disk; negative offsets count back from its end.
    pub sig_offset: i64,
    /// The bytes found there.
    pub contents: Vec<u8>,
}

/// One volume of a device's topology (`pnfs_block_volume4`). Volumes that
/// build on others name them by their index in the device's volume array,
/// and may only name earlier entries (RFC 5663 sec. 2.2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockVolume4 {
    /// A whole disk, found by its signature (`PNFS_BLOCK_VOLUME_SIMPLE`, 0).
    Simple {
        /// The signature: up to 16 components, all of which must match.
        signature: Vec<BlockSigComponent4>,
    },
    /// Part of another volume (`PNFS_BLOCK_VOLUME_SLICE`, 1).
    Slice {
        /// Offset of the slice within that volume, in bytes.
        start: u64,
        /// Length of the slice, in bytes.
        length: u64,
        /// Index of the volume sliced.
        volume: u32,
    },
    /// Volumes laid end to end (`PNFS_BLOCK_VOLUME_CONCAT`, 2).
    Concat {
        /// Indices of the volumes, in order.
        volumes: Vec<u32>,
    },
    /// Volumes of equal size, striped (`PNFS_BLOCK_VOLUME_STRIPE`, 3).
    Stripe {
        /// Stripe unit size, in bytes.
        stripe_unit: u64,
        /// Indices of the volumes striped across.
        volumes: Vec<u32>,
    },
}

/// A logical volume (`pnfs_block_deviceaddr4`), the `da_addr_body` of a
/// block-layout device. The last volume in the array is the one the
/// layout's extents refer to; the others are its parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockDeviceAddr4 {
    /// The volumes, parts before the wholes built from them.
    pub volumes: Vec<BlockVolume4>,
}

/// What an extent's storage holds (`pnfs_block_extent_state4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BlockExtentState4 {
    /// Valid data, readable and writable (`PNFS_BLOCK_READ_WRITE_DATA`, 0).
    ReadWriteData,
    /// Valid data, read-only (`PNFS_BLOCK_READ_DATA`, 1).
    ReadData,
    /// Allocated but never written: reads must return zeros without
    /// touching the storage (`PNFS_BLOCK_INVALID_DATA`, 2).
    InvalidData,
    /// A hole: no storage (`PNFS_BLOCK_NONE_DATA`, 3).
    NoneData,
    /// A state the RFC does not define.
    Other(u32),
}

impl BlockExtentState4 {
    /// Decode the wire value.
    #[must_use]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::ReadWriteData,
            1 => Self::ReadData,
            2 => Self::InvalidData,
            3 => Self::NoneData,
            other => Self::Other(other),
        }
    }

    /// The wire value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::ReadWriteData => 0,
            Self::ReadData => 1,
            Self::InvalidData => 2,
            Self::NoneData => 3,
            Self::Other(v) => v,
        }
    }
}

/// A run of a file on a volume (`pnfs_block_extent4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockExtent4 {
    /// The logical volume.
    pub vol_id: DeviceId4,
    /// First byte of the file the extent covers.
    pub file_offset: u64,
    /// Bytes covered.
    pub length: u64,
    /// Where the extent starts on the volume, in bytes.
    pub storage_offset: u64,
    /// What the storage holds.
    pub state: BlockExtentState4,
}

impl BlockExtent4 {
    /// Whether the extent covers the byte at `file_offset`.
    #[must_use]
    pub const fn contains(&self, file_offset: u64) -> bool {
        file_offset >= self.file_offset && file_offset - self.file_offset < self.length
    }

    /// Bytes remaining in this extent starting at `file_offset`, or `None` if
    /// `file_offset` is outside the extent.
    #[must_use]
    pub const fn remaining_from(&self, file_offset: u64) -> Option<u64> {
        if !self.contains(file_offset) {
            return None;
        }
        Some(self.length - (file_offset - self.file_offset))
    }

    /// Where the byte at `file_offset` is on the volume, when the extent
    /// covers it and has storage (`ReadWriteData`, `ReadData`, or
    /// `InvalidData`).
    #[must_use]
    pub fn storage_offset_of(&self, file_offset: u64) -> Option<u64> {
        if !self.contains(file_offset) || matches!(self.state, BlockExtentState4::NoneData) {
            return None;
        }
        self.storage_offset.checked_add(file_offset - self.file_offset)
    }

    /// Volume offset for a **read** at `file_offset` (`ReadWriteData` or
    /// `ReadData` only; `InvalidData` and `NoneData` must return zeros without
    /// reading storage per RFC 5663 sec. 2.3.1).
    #[must_use]
    pub fn readable_storage_offset_of(&self, file_offset: u64) -> Option<u64> {
        if !matches!(self.state, BlockExtentState4::ReadWriteData | BlockExtentState4::ReadData) {
            return None;
        }
        self.storage_offset_of(file_offset)
    }

    /// Volume offset for a **write** at `file_offset` (`ReadWriteData` or
    /// `InvalidData` only; `ReadData` and `NoneData` are not writable per
    /// RFC 5663 sec. 2.3.1).
    #[must_use]
    pub fn writable_storage_offset_of(&self, file_offset: u64) -> Option<u64> {
        if !matches!(self.state, BlockExtentState4::ReadWriteData | BlockExtentState4::InvalidData) {
            return None;
        }
        self.storage_offset_of(file_offset)
    }
}

/// A block layout segment (`pnfs_block_layout4`), the `loc_body` of a
/// layout of type `LAYOUT4_BLOCK_VOLUME`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockLayout4 {
    /// The extents.
    pub extents: Vec<BlockExtent4>,
}

impl BlockLayout4 {
    /// The first extent covering the byte at `file_offset`, if any.
    ///
    /// Note that copy-on-write layouts may contain overlapping `ReadData` and
    /// `InvalidData` extents at the same offset (RFC 5663 sec. 2.3.1); prefer
    /// [`read_extent_at`](Self::read_extent_at) or
    /// [`write_extent_at`](Self::write_extent_at) when performing I/O.
    #[must_use]
    pub fn extent_at(&self, file_offset: u64) -> Option<&BlockExtent4> {
        self.extents.iter().find(|e| e.contains(file_offset))
    }

    /// Every extent covering `file_offset` (e.g., overlapping `ReadData` and
    /// `InvalidData` extents in a copy-on-write layout, RFC 5663 sec. 2.3.1).
    pub fn extents_at(&self, file_offset: u64) -> impl Iterator<Item = &BlockExtent4> {
        self.extents.iter().filter(move |e| e.contains(file_offset))
    }

    /// The extent to consult for a **read** at `file_offset`.
    ///
    /// Prefers an extent holding readable data (`ReadWriteData` or `ReadData`)
    /// over an overlapping `InvalidData` copy-on-write target, falling back to
    /// any covering extent (whose `InvalidData`/`NoneData` state signals zero
    /// fill).
    #[must_use]
    pub fn read_extent_at(&self, file_offset: u64) -> Option<&BlockExtent4> {
        self.extents_at(file_offset).find(|e| matches!(e.state, BlockExtentState4::ReadWriteData | BlockExtentState4::ReadData)).or_else(|| self.extent_at(file_offset))
    }

    /// The extent to target for a **write** at `file_offset` (`ReadWriteData`
    /// or `InvalidData`, skipping any overlapping read-only `ReadData` source
    /// extent in a copy-on-write layout per RFC 5663 sec. 2.3.1).
    #[must_use]
    pub fn write_extent_at(&self, file_offset: u64) -> Option<&BlockExtent4> {
        self.extents_at(file_offset).find(|e| matches!(e.state, BlockExtentState4::ReadWriteData | BlockExtentState4::InvalidData))
    }
}

/// Extents the client has written (`pnfs_block_layoutupdate4`), the
/// `lou_body` of a LAYOUTCOMMIT: the server may now mark them valid.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockLayoutUpdate4 {
    /// The extents that now hold valid data.
    pub commit_list: Vec<BlockExtent4>,
}

impl BlockLayoutUpdate4 {
    /// Validate that every committed extent has non-zero length, block-aligned
    /// offsets/lengths, and state `ReadWriteData` (RFC 5663 sec. 2.3.3).
    #[must_use]
    pub fn validate(&self, blksize: u32) -> bool {
        if blksize == 0 {
            return false;
        }
        let b = u64::from(blksize);
        self.commit_list.iter().all(|e| e.length > 0 && e.state == BlockExtentState4::ReadWriteData && e.file_offset % b == 0 && e.length % b == 0 && e.storage_offset % b == 0)
    }
}

/// A physical disk offset produced by [`BlockDeviceAddr4::resolve_offset`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockPhysicalLocation {
    /// Index of the leaf `BlockVolume4::Simple` entry in `volumes`.
    pub volume_index: usize,
    /// Byte offset on that disk.
    pub disk_offset: u64,
    /// Contiguous bytes remaining on this disk from `disk_offset` before a
    /// slice/concat/stripe boundary.
    pub remaining: u64,
}

/// Why a block volume topology offset could not be resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BlockVolumeError {
    /// The volume topology is empty or not well-formed (RFC 5663 sec. 2.2.2).
    MalformedTopology,
    /// A `Simple` volume's size was not provided in `simple_sizes`.
    MissingVolumeSize,
    /// `volume_offset` lies past the end of the volume.
    OutOfRange,
    /// An arithmetic computation overflowed `u64`.
    Overflow,
}

impl std::fmt::Display for BlockVolumeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::MalformedTopology => "block volume topology is malformed",
            Self::MissingVolumeSize => "missing disk size for a simple volume",
            Self::OutOfRange => "offset is beyond the end of the block volume",
            Self::Overflow => "block volume offset calculation overflowed",
        })
    }
}

impl std::error::Error for BlockVolumeError {}

/// A bound on how long a client's I/O can stay in flight
/// (`pnfs_block_layouthint4`), the `loh_body` of a block-layout hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockLayoutHint4 {
    /// The longest any I/O the client issues can take, in seconds.
    pub maximum_io_time: u64,
}

impl BlockDeviceAddr4 {
    /// Whether the volume topology is non-empty, acyclic (references only
    /// earlier entries), has valid signature counts, non-empty composite
    /// volumes, non-zero stripe units, and non-overflowing slices (RFC 5663
    /// sec. 2.2.2).
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        !self.volumes.is_empty()
            && self.volumes.iter().enumerate().all(|(i, vol)| {
                let earlier = |idx: &u32| (*idx as usize) < i;
                match vol {
                    BlockVolume4::Simple { signature } => signature.len() <= PNFS_BLOCK_MAX_SIG_COMP,
                    BlockVolume4::Slice { start, length, volume } => earlier(volume) && start.checked_add(*length).is_some(),
                    BlockVolume4::Concat { volumes } => !volumes.is_empty() && volumes.iter().all(earlier),
                    BlockVolume4::Stripe { stripe_unit, volumes } => *stripe_unit > 0 && !volumes.is_empty() && volumes.iter().all(earlier),
                }
            })
    }

    /// Resolve `volume_offset` on the top-level (last) volume down to a leaf
    /// [`BlockVolume4::Simple`] disk and byte offset (RFC 5663 sec. 2.2.2).
    ///
    /// `simple_sizes` supplies the byte size of each volume in `self.volumes`
    /// indexed by position (only entries corresponding to `Simple` volumes are
    /// read; composite volume sizes are computed recursively).
    ///
    /// # Errors
    ///
    /// Returns [`BlockVolumeError`] when the topology is invalid, a disk size
    /// is missing, or `volume_offset` is out of range.
    pub fn resolve_offset(&self, volume_offset: u64, simple_sizes: &[u64]) -> Result<BlockPhysicalLocation, BlockVolumeError> {
        if !self.is_well_formed() {
            return Err(BlockVolumeError::MalformedTopology);
        }
        let sizes = self.compute_sizes(simple_sizes)?;
        let root = self.volumes.len() - 1;
        self.resolve_at(root, volume_offset, &sizes)
    }

    fn compute_sizes(&self, simple_sizes: &[u64]) -> Result<Vec<u64>, BlockVolumeError> {
        let mut sizes = Vec::with_capacity(self.volumes.len());
        for (i, vol) in self.volumes.iter().enumerate() {
            let size = match vol {
                BlockVolume4::Simple { .. } => *simple_sizes.get(i).ok_or(BlockVolumeError::MissingVolumeSize)?,
                BlockVolume4::Slice { start, length, volume } => {
                    let base = *sizes.get(*volume as usize).ok_or(BlockVolumeError::MalformedTopology)?;
                    let end = start.checked_add(*length).ok_or(BlockVolumeError::Overflow)?;
                    if end > base {
                        return Err(BlockVolumeError::MalformedTopology);
                    }
                    *length
                },
                BlockVolume4::Concat { volumes } => {
                    let mut total = 0u64;
                    for &v in volumes {
                        let part = *sizes.get(v as usize).ok_or(BlockVolumeError::MalformedTopology)?;
                        total = total.checked_add(part).ok_or(BlockVolumeError::Overflow)?;
                    }
                    total
                },
                BlockVolume4::Stripe { volumes, .. } => {
                    let mut min_size = u64::MAX;
                    for &v in volumes {
                        let part = *sizes.get(v as usize).ok_or(BlockVolumeError::MalformedTopology)?;
                        min_size = min_size.min(part);
                    }
                    min_size.checked_mul(volumes.len() as u64).ok_or(BlockVolumeError::Overflow)?
                },
            };
            sizes.push(size);
        }
        Ok(sizes)
    }

    fn resolve_at(&self, mut idx: usize, mut offset: u64, sizes: &[u64]) -> Result<BlockPhysicalLocation, BlockVolumeError> {
        let mut bound = u64::MAX;
        loop {
            let vol_size = *sizes.get(idx).ok_or(BlockVolumeError::MalformedTopology)?;
            if offset >= vol_size {
                return Err(BlockVolumeError::OutOfRange);
            }
            bound = bound.min(vol_size - offset);
            match self.volumes.get(idx).ok_or(BlockVolumeError::MalformedTopology)? {
                BlockVolume4::Simple { .. } => {
                    return Ok(BlockPhysicalLocation { volume_index: idx, disk_offset: offset, remaining: bound });
                },
                BlockVolume4::Slice { start, length, volume } => {
                    bound = bound.min(length - offset);
                    offset = start.checked_add(offset).ok_or(BlockVolumeError::Overflow)?;
                    idx = *volume as usize;
                },
                BlockVolume4::Concat { volumes } => {
                    let mut acc = 0u64;
                    let mut found = None;
                    for &child in volumes {
                        let part = *sizes.get(child as usize).ok_or(BlockVolumeError::MalformedTopology)?;
                        if offset - acc < part {
                            found = Some((child as usize, offset - acc, part - (offset - acc)));
                            break;
                        }
                        acc += part;
                    }
                    let (next_idx, next_off, part_rem) = found.ok_or(BlockVolumeError::OutOfRange)?;
                    bound = bound.min(part_rem);
                    idx = next_idx;
                    offset = next_off;
                },
                BlockVolume4::Stripe { stripe_unit, volumes } => {
                    let su = *stripe_unit;
                    let width = volumes.len() as u64;
                    let unit_num = offset / su;
                    let within = offset % su;
                    let child_pos = usize::try_from(unit_num % width).map_err(|_| BlockVolumeError::Overflow)?;
                    let child = *volumes.get(child_pos).ok_or(BlockVolumeError::MalformedTopology)?;
                    let stripe_row = unit_num / width;
                    let child_off = stripe_row.checked_mul(su).and_then(|v| v.checked_add(within)).ok_or(BlockVolumeError::Overflow)?;
                    bound = bound.min(su - within);
                    idx = child as usize;
                    offset = child_off;
                },
            }
        }
    }
}

impl XdrEncode for BlockSigComponent4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.i64(self.sig_offset);
        e.opaque(&self.contents);
    }
}

impl XdrDecode for BlockSigComponent4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { sig_offset: d.i64()?, contents: d.opaque()? })
    }
}

impl XdrEncode for BlockVolume4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        match self {
            Self::Simple { signature } => {
                e.u32(0);
                e.enc_list(signature);
            },
            Self::Slice { start, length, volume } => {
                e.u32(1);
                e.u64(*start);
                e.u64(*length);
                e.u32(*volume);
            },
            Self::Concat { volumes } => {
                e.u32(2);
                e.list(volumes, |e, v| e.u32(*v));
            },
            Self::Stripe { stripe_unit, volumes } => {
                e.u32(3);
                e.u64(*stripe_unit);
                e.list(volumes, |e, v| e.u32(*v));
            },
        }
    }
}

impl XdrDecode for BlockVolume4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        match d.u32()? {
            0 => {
                let signature: Vec<BlockSigComponent4> = d.dec_list()?;
                if signature.len() > PNFS_BLOCK_MAX_SIG_COMP {
                    return Err(onc_xdr::Error::ObjectTooLarge(signature.len()));
                }
                Ok(Self::Simple { signature })
            },
            1 => Ok(Self::Slice { start: d.u64()?, length: d.u64()?, volume: d.u32()? }),
            2 => Ok(Self::Concat { volumes: d.list(Dec::u32)? }),
            3 => Ok(Self::Stripe { stripe_unit: d.u64()?, volumes: d.list(Dec::u32)? }),
            other => Err(onc_xdr::Error::InvalidEnumValue(other)),
        }
    }
}

impl XdrEncode for BlockDeviceAddr4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.enc_list(&self.volumes);
    }
}

impl XdrDecode for BlockDeviceAddr4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { volumes: d.dec_list()? })
    }
}

impl XdrEncode for BlockExtent4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.fixed(&self.vol_id);
        e.u64(self.file_offset);
        e.u64(self.length);
        e.u64(self.storage_offset);
        e.u32(self.state.as_u32());
    }
}

impl XdrDecode for BlockExtent4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { vol_id: d.fixed()?, file_offset: d.u64()?, length: d.u64()?, storage_offset: d.u64()?, state: BlockExtentState4::from_u32(d.u32()?) })
    }
}

impl XdrEncode for BlockLayout4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.enc_list(&self.extents);
    }
}

impl XdrDecode for BlockLayout4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { extents: d.dec_list()? })
    }
}

impl XdrEncode for BlockLayoutUpdate4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.enc_list(&self.commit_list);
    }
}

impl XdrDecode for BlockLayoutUpdate4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { commit_list: d.dec_list()? })
    }
}

impl XdrEncode for BlockLayoutHint4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u64(self.maximum_io_time);
    }
}

impl XdrDecode for BlockLayoutHint4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { maximum_io_time: d.u64()? })
    }
}

body_codec!(BlockDeviceAddr4, BlockLayout4, BlockLayoutUpdate4, BlockLayoutHint4);

#[cfg(test)]
mod tests {
    use super::*;

    fn extent(file_offset: u64, length: u64, storage_offset: u64, state: BlockExtentState4) -> BlockExtent4 {
        BlockExtent4 { vol_id: [1; 16], file_offset, length, storage_offset, state }
    }

    #[test]
    fn extents_locate_bytes_on_the_volume() {
        let layout = BlockLayout4 { extents: vec![extent(0, 4096, 1 << 20, BlockExtentState4::ReadWriteData), extent(4096, 4096, 0, BlockExtentState4::NoneData), extent(8192, 4096, 2 << 20, BlockExtentState4::InvalidData)] };
        assert_eq!(layout.extent_at(100).unwrap().storage_offset_of(100), Some((1 << 20) + 100));
        assert_eq!(layout.extent_at(4095).unwrap().file_offset, 0);
        // A hole has no storage.
        assert_eq!(layout.extent_at(5000).unwrap().storage_offset_of(5000), None);
        assert_eq!(layout.extent_at(8192).unwrap().storage_offset_of(8192), Some(2 << 20));
        assert!(layout.extent_at(12288).is_none());
        // An extent at the top of the offset space does not wrap.
        let top = extent(u64::MAX - 10, 10, u64::MAX - 5, BlockExtentState4::ReadData);
        assert!(top.contains(u64::MAX - 1));
        assert_eq!(top.storage_offset_of(u64::MAX - 1), None, "the storage offset would overflow");
    }

    #[test]
    fn a_topology_may_only_refer_backwards() {
        let good = BlockDeviceAddr4 { volumes: vec![BlockVolume4::Simple { signature: vec![BlockSigComponent4 { sig_offset: -512, contents: vec![1, 2, 3] }] }, BlockVolume4::Slice { start: 0, length: 1 << 30, volume: 0 }, BlockVolume4::Stripe { stripe_unit: 65536, volumes: vec![0, 1] }] };
        assert!(good.is_well_formed());
        let forward = BlockDeviceAddr4 { volumes: vec![BlockVolume4::Concat { volumes: vec![1] }, BlockVolume4::Simple { signature: vec![] }] };
        assert!(!forward.is_well_formed());
        let itself = BlockDeviceAddr4 { volumes: vec![BlockVolume4::Slice { start: 0, length: 1, volume: 0 }] };
        assert!(!itself.is_well_formed());
    }

    #[test]
    fn bodies_round_trip() {
        let device = BlockDeviceAddr4 {
            volumes: vec![BlockVolume4::Simple { signature: vec![BlockSigComponent4 { sig_offset: -512, contents: vec![1, 2, 3] }] }, BlockVolume4::Slice { start: 5, length: 6, volume: 0 }, BlockVolume4::Concat { volumes: vec![0, 1] }, BlockVolume4::Stripe { stripe_unit: 7, volumes: vec![2] }],
        };
        assert_eq!(BlockDeviceAddr4::decode_body(&device.encode_body().unwrap()).unwrap(), device);
        let layout = BlockLayout4 { extents: vec![extent(1, 2, 3, BlockExtentState4::ReadData), extent(4, 5, 6, BlockExtentState4::Other(9))] };
        assert_eq!(BlockLayout4::decode_body(&layout.encode_body().unwrap()).unwrap(), layout);
        let update = BlockLayoutUpdate4 { commit_list: layout.extents.clone() };
        assert_eq!(BlockLayoutUpdate4::decode_body(&update.encode_body().unwrap()).unwrap(), update);
        let hint = BlockLayoutHint4 { maximum_io_time: 30 };
        assert_eq!(BlockLayoutHint4::decode_body(&hint.encode_body().unwrap()).unwrap(), hint);
    }

    #[test]
    fn an_oversized_signature_is_refused() {
        let big = BlockDeviceAddr4 { volumes: vec![BlockVolume4::Simple { signature: vec![BlockSigComponent4 { sig_offset: 0, contents: vec![] }; PNFS_BLOCK_MAX_SIG_COMP + 1] }] };
        assert!(!big.is_well_formed());
        assert!(BlockDeviceAddr4::decode_body(&big.encode_body().unwrap()).is_err());
    }

    #[test]
    fn cow_extents_topology_resolution_and_gpt_guid() {
        assert_eq!(PNFS_BLOCK_GPT_PARTITION_GUID, "e5b72a69-23e5-4b4d-b176-16532674fc34");
        assert_eq!(&PNFS_BLOCK_GPT_PARTITION_GUID_BYTES[..4], &0xe5b7_2a69u32.to_le_bytes());

        // CoW layout: overlapping ReadData (source) and InvalidData (write target).
        let cow = BlockLayout4 { extents: vec![extent(0, 4096, 100_000, BlockExtentState4::InvalidData), extent(0, 4096, 200_000, BlockExtentState4::ReadData)] };
        assert_eq!(cow.extents_at(128).count(), 2);
        assert_eq!(cow.read_extent_at(128).unwrap().readable_storage_offset_of(128), Some(200_128));
        assert_eq!(cow.write_extent_at(128).unwrap().writable_storage_offset_of(128), Some(100_128));
        assert_eq!(cow.read_extent_at(128).unwrap().remaining_from(128), Some(4096 - 128));

        // Topology: 2 Simple disks (1 MiB each) -> Slices -> Concat -> Stripe.
        let topo = BlockDeviceAddr4 {
            volumes: vec![
                BlockVolume4::Simple { signature: vec![] },                      // 0: 100_000
                BlockVolume4::Simple { signature: vec![] },                      // 1: 100_000
                BlockVolume4::Slice { start: 4096, length: 16_384, volume: 0 },  // 2: [4096..20480) of disk 0
                BlockVolume4::Slice { start: 8192, length: 16_384, volume: 1 },  // 3: [8192..24576) of disk 1
                BlockVolume4::Stripe { stripe_unit: 4096, volumes: vec![2, 3] }, // 4: 32_768 striped
                BlockVolume4::Concat { volumes: vec![4, 2] },                    // 5: 49_152 total
            ],
        };
        let sizes = [100_000, 100_000];
        // Offset 4096 + 100 falls in stripe unit 1 (vol 3 -> disk 1 @ 8192 + 100).
        let loc1 = topo.resolve_offset(4096 + 100, &sizes).unwrap();
        assert_eq!(loc1, BlockPhysicalLocation { volume_index: 1, disk_offset: 8192 + 100, remaining: 3996 });
        // Offset 32_768 + 50 falls in second concat entry (vol 2 -> disk 0 @ 4096 + 50).
        let loc2 = topo.resolve_offset(32_768 + 50, &sizes).unwrap();
        assert_eq!(loc2, BlockPhysicalLocation { volume_index: 0, disk_offset: 4096 + 50, remaining: 16_384 - 50 });
        assert_eq!(topo.resolve_offset(49_152, &sizes), Err(BlockVolumeError::OutOfRange));

        // BlockLayoutUpdate4 validation.
        assert!(BlockLayoutUpdate4 { commit_list: vec![extent(0, 4096, 8192, BlockExtentState4::ReadWriteData)] }.validate(4096));
        assert!(!BlockLayoutUpdate4 { commit_list: vec![extent(1, 4096, 8192, BlockExtentState4::ReadWriteData)] }.validate(4096));
        assert!(!BlockLayoutUpdate4 { commit_list: vec![extent(0, 4096, 8192, BlockExtentState4::ReadData)] }.validate(4096));
    }
}
