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

/// Most components in one disk signature (`PNFS_BLOCK_MAX_SIG_COMP`).
pub const PNFS_BLOCK_MAX_SIG_COMP: usize = 16;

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
/// and may only name earlier entries (RFC 5663 sec. 2.2.1).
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

    /// Where the byte at `file_offset` is on the volume, when the extent
    /// covers it and has storage.
    #[must_use]
    pub fn storage_offset_of(&self, file_offset: u64) -> Option<u64> {
        if !self.contains(file_offset) || matches!(self.state, BlockExtentState4::NoneData) {
            return None;
        }
        self.storage_offset.checked_add(file_offset - self.file_offset)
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
    /// The extent covering the byte at `file_offset`, if the layout has one.
    #[must_use]
    pub fn extent_at(&self, file_offset: u64) -> Option<&BlockExtent4> {
        self.extents.iter().find(|e| e.contains(file_offset))
    }
}

/// Extents the client has written (`pnfs_block_layoutupdate4`), the
/// `lou_body` of a LAYOUTCOMMIT: the server may now mark them valid.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockLayoutUpdate4 {
    /// The extents that now hold valid data.
    pub commit_list: Vec<BlockExtent4>,
}

/// A bound on how long a client's I/O can stay in flight
/// (`pnfs_block_layouthint4`), the `loh_body` of a block-layout hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockLayoutHint4 {
    /// The longest any I/O the client issues can take, in seconds.
    pub maximum_io_time: u64,
}

impl BlockDeviceAddr4 {
    /// Whether every volume that names others names only earlier entries,
    /// as RFC 5663 sec. 2.2.1 requires. A topology that fails this could
    /// refer to itself.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.volumes.iter().enumerate().all(|(i, vol)| {
            let earlier = |idx: &u32| (*idx as usize) < i;
            match vol {
                BlockVolume4::Simple { signature } => signature.len() <= PNFS_BLOCK_MAX_SIG_COMP,
                BlockVolume4::Slice { volume, .. } => earlier(volume),
                BlockVolume4::Concat { volumes } | BlockVolume4::Stripe { volumes, .. } => volumes.iter().all(earlier),
            }
        })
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
}
