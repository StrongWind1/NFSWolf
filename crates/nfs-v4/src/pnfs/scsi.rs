//! The SCSI layout (`LAYOUT4_SCSI`, [RFC 8154]).
//!
//! The successor to the block layout: extents on SCSI logical units the
//! client reaches itself, identified by their device identification
//! descriptors and fenced with persistent reservations. [RFC 9561] maps the
//! same layout onto NVMe namespaces.
//!
//! [RFC 8154]: https://www.rfc-editor.org/rfc/rfc8154
//! [RFC 9561]: https://www.rfc-editor.org/rfc/rfc9561

use std::io::{Read, Write};

use crate::pnfs::body_codec;
use crate::wire_v41::DeviceId4;
use crate::xdr::{Dec, Enc, XdrDecode, XdrEncode};

/// The designator is binary (`PS_CODE_SET_BINARY`, SPC-4).
pub const PS_CODE_SET_BINARY: u32 = 1;
/// The designator is ASCII (`PS_CODE_SET_ASCII`).
pub const PS_CODE_SET_ASCII: u32 = 2;
/// The designator is UTF-8 (`PS_CODE_SET_UTF8`).
pub const PS_CODE_SET_UTF8: u32 = 3;

/// A T10 vendor ID based designator (`PS_DESIGNATOR_T10`).
pub const PS_DESIGNATOR_T10: u32 = 1;
/// An EUI-64 based designator (`PS_DESIGNATOR_EUI64`).
pub const PS_DESIGNATOR_EUI64: u32 = 2;
/// An NAA designator (`PS_DESIGNATOR_NAA`).
pub const PS_DESIGNATOR_NAA: u32 = 3;
/// A SCSI name string (`PS_DESIGNATOR_NAME`).
pub const PS_DESIGNATOR_NAME: u32 = 8;

/// How an NVMe namespace is named in a SCSI layout (RFC 9561 sec. 2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NvmeNamespaceId {
    /// A 16-byte Namespace Globally Unique Identifier.
    Nguid([u8; 16]),
    /// An 8-byte IEEE Extended Unique Identifier.
    Eui64([u8; 8]),
}

/// One volume of a device's topology (`pnfs_scsi_volume4`). Volumes that
/// build on others name them by index in the device's volume array, and may
/// only name earlier entries (RFC 8154 sec. 2.3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScsiVolume4 {
    /// Part of another volume (`PNFS_SCSI_VOLUME_SLICE`, 1).
    Slice {
        /// Offset of the slice within that volume, in bytes.
        start: u64,
        /// Length of the slice, in bytes.
        length: u64,
        /// Index of the volume sliced.
        volume: u32,
    },
    /// Volumes laid end to end (`PNFS_SCSI_VOLUME_CONCAT`, 2).
    Concat {
        /// Indices of the volumes, in order.
        volumes: Vec<u32>,
    },
    /// Volumes of equal size, striped (`PNFS_SCSI_VOLUME_STRIPE`, 3).
    Stripe {
        /// Stripe unit size, in bytes.
        stripe_unit: u64,
        /// Indices of the volumes striped across.
        volumes: Vec<u32>,
    },
    /// A whole logical unit (`PNFS_SCSI_VOLUME_BASE`, 4).
    Base {
        /// How the designator is encoded: a `PS_CODE_SET_*` value.
        code_set: u32,
        /// What kind of designator it is: a `PS_DESIGNATOR_*` value.
        designator_type: u32,
        /// The designator, from the unit's Device Identification VPD page.
        designator: Vec<u8>,
        /// The reservation key the client registers with the unit before
        /// doing I/O, so the server can fence it.
        pr_key: u64,
    },
}

impl ScsiVolume4 {
    /// The NVMe namespace a base volume names, when it is one.
    ///
    /// RFC 9561 sec. 2.1: an NVMe namespace is a base volume with a binary
    /// EUI64 designator of 16 bytes (an NGUID) or 8 bytes (an EUI64). A
    /// SCSI unit's EUI-64 designator can also be 8 or 16 bytes, so this
    /// says what the volume would be if the transport is NVMe, not that it
    /// is.
    #[must_use]
    pub fn nvme_namespace_id(&self) -> Option<NvmeNamespaceId> {
        match self {
            Self::Base { code_set: PS_CODE_SET_BINARY, designator_type: PS_DESIGNATOR_EUI64, designator, .. } => {
                if let Ok(nguid) = <[u8; 16]>::try_from(designator.as_slice()) {
                    Some(NvmeNamespaceId::Nguid(nguid))
                } else {
                    <[u8; 8]>::try_from(designator.as_slice()).ok().map(NvmeNamespaceId::Eui64)
                }
            },
            _ => None,
        }
    }
}

/// A logical volume (`pnfs_scsi_deviceaddr4`), the `da_addr_body` of a
/// SCSI-layout device. The last volume in the array is the one the
/// layout's extents refer to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScsiDeviceAddr4 {
    /// The volumes, parts before the wholes built from them.
    pub volumes: Vec<ScsiVolume4>,
}

impl ScsiDeviceAddr4 {
    /// Whether every volume that names others names only earlier entries.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.volumes.iter().enumerate().all(|(i, vol)| {
            let earlier = |idx: &u32| (*idx as usize) < i;
            match vol {
                ScsiVolume4::Base { .. } => true,
                ScsiVolume4::Slice { volume, .. } => earlier(volume),
                ScsiVolume4::Concat { volumes } | ScsiVolume4::Stripe { volumes, .. } => volumes.iter().all(earlier),
            }
        })
    }
}

/// What an extent's storage holds (`pnfs_scsi_extent_state4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScsiExtentState4 {
    /// Valid data, readable and writable (`PNFS_SCSI_READ_WRITE_DATA`, 0).
    ReadWriteData,
    /// Valid data, read-only (`PNFS_SCSI_READ_DATA`, 1).
    ReadData,
    /// Allocated but never written: the client must not read it
    /// (`PNFS_SCSI_INVALID_DATA`, 2).
    InvalidData,
    /// A hole: the client must neither read nor write it
    /// (`PNFS_SCSI_NONE_DATA`, 3).
    NoneData,
    /// A state the RFC does not define.
    Other(u32),
}

impl ScsiExtentState4 {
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

/// A run of a file on a volume (`pnfs_scsi_extent4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScsiExtent4 {
    /// The logical volume.
    pub vol_id: DeviceId4,
    /// First byte of the file the extent covers.
    pub file_offset: u64,
    /// Bytes covered.
    pub length: u64,
    /// Where the extent starts on the volume, in bytes.
    pub storage_offset: u64,
    /// What the storage holds.
    pub state: ScsiExtentState4,
}

impl ScsiExtent4 {
    /// Whether the extent covers the byte at `file_offset`.
    #[must_use]
    pub const fn contains(&self, file_offset: u64) -> bool {
        file_offset >= self.file_offset && file_offset - self.file_offset < self.length
    }

    /// Where the byte at `file_offset` is on the volume, when the extent
    /// covers it and has storage.
    #[must_use]
    pub fn storage_offset_of(&self, file_offset: u64) -> Option<u64> {
        if !self.contains(file_offset) || matches!(self.state, ScsiExtentState4::NoneData) {
            return None;
        }
        self.storage_offset.checked_add(file_offset - self.file_offset)
    }
}

/// A SCSI layout segment (`pnfs_scsi_layout4`), the `loc_body` of a layout
/// of type `LAYOUT4_SCSI`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScsiLayout4 {
    /// The extents.
    pub extents: Vec<ScsiExtent4>,
}

impl ScsiLayout4 {
    /// The extent covering the byte at `file_offset`, if the layout has one.
    #[must_use]
    pub fn extent_at(&self, file_offset: u64) -> Option<&ScsiExtent4> {
        self.extents.iter().find(|e| e.contains(file_offset))
    }
}

/// A byte range of a file (`pnfs_scsi_range4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScsiRange4 {
    /// First byte.
    pub file_offset: u64,
    /// Length, in bytes.
    pub length: u64,
}

/// Ranges the client has written (`pnfs_scsi_layoutupdate4`), the
/// `lou_body` of a LAYOUTCOMMIT: the server may now mark them valid.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScsiLayoutUpdate4 {
    /// The ranges that now hold valid data.
    pub commit_list: Vec<ScsiRange4>,
}

impl XdrEncode for ScsiVolume4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        match self {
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
            Self::Base { code_set, designator_type, designator, pr_key } => {
                e.u32(4);
                e.u32(*code_set);
                e.u32(*designator_type);
                e.opaque(designator);
                e.u64(*pr_key);
            },
        }
    }
}

impl XdrDecode for ScsiVolume4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        match d.u32()? {
            1 => Ok(Self::Slice { start: d.u64()?, length: d.u64()?, volume: d.u32()? }),
            2 => Ok(Self::Concat { volumes: d.list(Dec::u32)? }),
            3 => Ok(Self::Stripe { stripe_unit: d.u64()?, volumes: d.list(Dec::u32)? }),
            4 => Ok(Self::Base { code_set: d.u32()?, designator_type: d.u32()?, designator: d.opaque()?, pr_key: d.u64()? }),
            other => Err(onc_xdr::Error::InvalidEnumValue(other)),
        }
    }
}

impl XdrEncode for ScsiDeviceAddr4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.enc_list(&self.volumes);
    }
}

impl XdrDecode for ScsiDeviceAddr4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { volumes: d.dec_list()? })
    }
}

impl XdrEncode for ScsiExtent4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.fixed(&self.vol_id);
        e.u64(self.file_offset);
        e.u64(self.length);
        e.u64(self.storage_offset);
        e.u32(self.state.as_u32());
    }
}

impl XdrDecode for ScsiExtent4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { vol_id: d.fixed()?, file_offset: d.u64()?, length: d.u64()?, storage_offset: d.u64()?, state: ScsiExtentState4::from_u32(d.u32()?) })
    }
}

impl XdrEncode for ScsiLayout4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.enc_list(&self.extents);
    }
}

impl XdrDecode for ScsiLayout4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { extents: d.dec_list()? })
    }
}

impl XdrEncode for ScsiRange4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u64(self.file_offset);
        e.u64(self.length);
    }
}

impl XdrDecode for ScsiRange4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { file_offset: d.u64()?, length: d.u64()? })
    }
}

impl XdrEncode for ScsiLayoutUpdate4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.enc_list(&self.commit_list);
    }
}

impl XdrDecode for ScsiLayoutUpdate4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { commit_list: d.dec_list()? })
    }
}

body_codec!(ScsiDeviceAddr4, ScsiLayout4, ScsiLayoutUpdate4);

#[cfg(test)]
mod tests {
    use super::*;

    fn base(designator: Vec<u8>) -> ScsiVolume4 {
        ScsiVolume4::Base { code_set: PS_CODE_SET_BINARY, designator_type: PS_DESIGNATOR_EUI64, designator, pr_key: 0xABCD }
    }

    /// RFC 9561 sec. 2.1: 16 bytes is an NGUID, 8 an EUI64, nothing else is
    /// an NVMe namespace.
    #[test]
    fn nvme_namespaces_are_recognised_by_designator_length() {
        assert_eq!(base(vec![7; 16]).nvme_namespace_id(), Some(NvmeNamespaceId::Nguid([7; 16])));
        assert_eq!(base(vec![7; 8]).nvme_namespace_id(), Some(NvmeNamespaceId::Eui64([7; 8])));
        assert_eq!(base(vec![7; 12]).nvme_namespace_id(), None);
        // T10 and NAME designators have no NVMe equivalent.
        let t10 = ScsiVolume4::Base { code_set: PS_CODE_SET_BINARY, designator_type: PS_DESIGNATOR_T10, designator: vec![7; 16], pr_key: 0 };
        assert_eq!(t10.nvme_namespace_id(), None);
        let ascii = ScsiVolume4::Base { code_set: PS_CODE_SET_ASCII, designator_type: PS_DESIGNATOR_EUI64, designator: vec![7; 16], pr_key: 0 };
        assert_eq!(ascii.nvme_namespace_id(), None);
        assert_eq!(ScsiVolume4::Concat { volumes: vec![] }.nvme_namespace_id(), None);
    }

    #[test]
    fn a_topology_may_only_refer_backwards() {
        let good = ScsiDeviceAddr4 { volumes: vec![base(vec![1; 8]), base(vec![2; 8]), ScsiVolume4::Stripe { stripe_unit: 65536, volumes: vec![0, 1] }] };
        assert!(good.is_well_formed());
        let forward = ScsiDeviceAddr4 { volumes: vec![ScsiVolume4::Slice { start: 0, length: 1, volume: 1 }, base(vec![1; 8])] };
        assert!(!forward.is_well_formed());
    }

    #[test]
    fn extents_locate_bytes_on_the_volume() {
        let layout = ScsiLayout4 { extents: vec![ScsiExtent4 { vol_id: [1; 16], file_offset: 0, length: 4096, storage_offset: 1 << 20, state: ScsiExtentState4::ReadWriteData }, ScsiExtent4 { vol_id: [1; 16], file_offset: 4096, length: 4096, storage_offset: 0, state: ScsiExtentState4::NoneData }] };
        assert_eq!(layout.extent_at(10).unwrap().storage_offset_of(10), Some((1 << 20) + 10));
        assert_eq!(layout.extent_at(4096).unwrap().storage_offset_of(4096), None);
        assert!(layout.extent_at(8192).is_none());
    }

    #[test]
    fn bodies_round_trip() {
        let device = ScsiDeviceAddr4 { volumes: vec![base(vec![1, 2, 3, 4, 5, 6, 7, 8]), ScsiVolume4::Slice { start: 1, length: 2, volume: 0 }, ScsiVolume4::Concat { volumes: vec![0, 1] }, ScsiVolume4::Stripe { stripe_unit: 3, volumes: vec![2] }] };
        assert_eq!(ScsiDeviceAddr4::decode_body(&device.encode_body().unwrap()).unwrap(), device);
        let layout = ScsiLayout4 { extents: vec![ScsiExtent4 { vol_id: [9; 16], file_offset: 1, length: 2, storage_offset: 3, state: ScsiExtentState4::Other(7) }] };
        assert_eq!(ScsiLayout4::decode_body(&layout.encode_body().unwrap()).unwrap(), layout);
        let update = ScsiLayoutUpdate4 { commit_list: vec![ScsiRange4 { file_offset: 0, length: 4096 }] };
        assert_eq!(ScsiLayoutUpdate4::decode_body(&update.encode_body().unwrap()).unwrap(), update);
        // Volume type 0 is the block layout's SIMPLE, which SCSI does not have.
        assert!(ScsiDeviceAddr4::decode_body(&[0, 0, 0, 1, 0, 0, 0, 0]).is_err());
    }
}
