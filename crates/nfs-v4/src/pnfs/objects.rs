//! The object layout (`LAYOUT4_OSD2_OBJECTS`, [RFC 5664]).
//!
//! An object layout maps a file onto objects held by T10 OSD2 object storage
//! devices. Few servers ever offered it, but it is one of the three layout
//! types NFSv4.1 was published with, and a server that does offer it sends
//! these bodies.
//!
//! [RFC 5664]: https://www.rfc-editor.org/rfc/rfc5664

use std::io::{Read, Write};

use crate::pnfs::body_codec;
use crate::wire::Netaddr4;
use crate::wire_v41::DeviceId4;
pub use crate::wire_v41::{PNFS_OSD_RCA4_TYPE_MASK_READ, PNFS_OSD_RCA4_TYPE_MASK_RW};
use crate::xdr::{Dec, Enc, XdrDecode, XdrEncode};

/// Component is missing / degraded (`PNFS_OSD_MISSING`, RFC 5664 sec. 4.1).
pub const PNFS_OSD_MISSING: u32 = 0;
/// OSD protocol version 1 (`PNFS_OSD_VERSION_1`, RFC 5664 sec. 4.1).
pub const PNFS_OSD_VERSION_1: u32 = 1;
/// OSD protocol version 2 (`PNFS_OSD_VERSION_2`, RFC 5664 sec. 4.1).
pub const PNFS_OSD_VERSION_2: u32 = 2;

/// Unprotected capability key (`PNFS_OSD_CAP_KEY_SEC_NONE`, RFC 5664 sec. 4.2).
pub const PNFS_OSD_CAP_KEY_SEC_NONE: u32 = 0;
/// Capability key protected with the session SSV (`PNFS_OSD_CAP_KEY_SEC_SSV`, RFC 5664 sec. 4.2).
pub const PNFS_OSD_CAP_KEY_SEC_SSV: u32 = 1;

/// RAID 0 striping with no parity (`PNFS_OSD_RAID_0`, RFC 5664 sec. 5.4.1).
pub const PNFS_OSD_RAID_0: u32 = 1;
/// RAID 4 with dedicated parity component (`PNFS_OSD_RAID_4`, RFC 5664 sec. 5.4.2).
pub const PNFS_OSD_RAID_4: u32 = 2;
/// RAID 5 with rotating parity (`PNFS_OSD_RAID_5`, RFC 5664 sec. 5.4.3).
pub const PNFS_OSD_RAID_5: u32 = 3;
/// RAID P+Q double-parity (`PNFS_OSD_RAID_PQ`, RFC 5664 sec. 5.4.4).
pub const PNFS_OSD_RAID_PQ: u32 = 4;

/// Anonymous OSD target identifier (`OBJ_TARGET_ANON`, RFC 5664 sec. 3.1).
pub const OBJ_TARGET_ANON: u32 = 1;
/// SCSI name string target identifier (`OBJ_TARGET_SCSI_NAME`, RFC 5664 sec. 3.1).
pub const OBJ_TARGET_SCSI_NAME: u32 = 2;
/// SCSI device identifier (`OBJ_TARGET_SCSI_DEVICE_ID`, RFC 5664 sec. 3.1).
pub const OBJ_TARGET_SCSI_DEVICE_ID: u32 = 3;

/// OSD I/O error (`PNFS_OSD_ERR_EIO`, RFC 5664 sec. 8.1).
pub const PNFS_OSD_ERR_EIO: u32 = 1;
/// OSD object not found (`PNFS_OSD_ERR_NOT_FOUND`, RFC 5664 sec. 8.1).
pub const PNFS_OSD_ERR_NOT_FOUND: u32 = 2;
/// OSD out of space (`PNFS_OSD_ERR_NO_SPACE`, RFC 5664 sec. 8.1).
pub const PNFS_OSD_ERR_NO_SPACE: u32 = 3;
/// OSD invalid capability/credential (`PNFS_OSD_ERR_BAD_CRED`, RFC 5664 sec. 8.1).
pub const PNFS_OSD_ERR_BAD_CRED: u32 = 4;
/// OSD access denied (`PNFS_OSD_ERR_NO_ACCESS`, RFC 5664 sec. 8.1).
pub const PNFS_OSD_ERR_NO_ACCESS: u32 = 5;
/// OSD unreachable (`PNFS_OSD_ERR_UNREACHABLE`, RFC 5664 sec. 8.1).
pub const PNFS_OSD_ERR_UNREACHABLE: u32 = 6;
/// OSD out of resources (`PNFS_OSD_ERR_RESOURCE`, RFC 5664 sec. 8.1).
pub const PNFS_OSD_ERR_RESOURCE: u32 = 7;

/// An object's identity (`pnfs_osd_objid4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsdObjId4 {
    /// The device holding the object.
    pub device: DeviceId4,
    /// The partition on that device.
    pub partition: u64,
    /// The object within the partition.
    pub object: u64,
}

/// An object and the capability to use it (`pnfs_osd_object_cred4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsdObjectCred4 {
    /// The object.
    pub object: OsdObjId4,
    /// The OSD protocol version: 0 missing, 1 OSD1, 2 OSD2
    /// (`pnfs_osd_version4`).
    pub osd_version: u32,
    /// How the capability key is protected: 0 none, 1 with the SSV
    /// (`pnfs_osd_cap_key_sec4`).
    pub cap_key_sec: u32,
    /// The capability key.
    pub capability_key: Vec<u8>,
    /// The capability.
    pub capability: Vec<u8>,
}

/// How the file is spread over its objects (`pnfs_osd_data_map4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsdDataMap4 {
    /// Number of component objects.
    pub num_comps: u32,
    /// Stripe unit size, in bytes.
    pub stripe_unit: u64,
    /// Devices in one RAID group; 0 for a single group.
    pub group_width: u32,
    /// Stripes per group before moving to the next.
    pub group_depth: u32,
    /// Mirrors beyond the first.
    pub mirror_cnt: u32,
    /// The RAID algorithm: 1 RAID 0, 2 RAID 4, 3 RAID 5, 4 RAID PQ
    /// (`pnfs_osd_raid_algorithm4`).
    pub raid_algorithm: u32,
}

/// An object layout segment (`pnfs_osd_layout4`), the `loc_body` of a
/// layout of type `LAYOUT4_OSD2_OBJECTS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsdLayout4 {
    /// How the file maps onto the components.
    pub map: OsdDataMap4,
    /// Index of the first component listed, within the file's full set.
    pub comps_index: u32,
    /// The components.
    pub components: Vec<OsdObjectCred4>,
}

/// Why an OSD data map is invalid or cannot locate an offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OsdMapError {
    /// `stripe_unit` is zero.
    ZeroStripeUnit,
    /// `num_comps` is zero or not divisible by `(mirror_cnt + 1)` (or by
    /// `group_width * (mirror_cnt + 1)`).
    InvalidComponentCount,
    /// `group_width` is non-zero but `group_depth` is zero.
    ZeroGroupDepth,
    /// `raid_algorithm` is not one of `PNFS_OSD_RAID_{0,4,5,PQ}`.
    UnknownRaidAlgorithm(u32),
    /// The stripe width does not exceed the number of parity components for
    /// the RAID algorithm.
    InsufficientStripeWidth,
    /// Object offset calculation overflowed `u64`.
    Overflow,
}

impl std::fmt::Display for OsdMapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroStripeUnit => f.write_str("OSD data map stripe_unit is zero"),
            Self::InvalidComponentCount => f.write_str("OSD data map num_comps does not divide evenly into mirrors/groups"),
            Self::ZeroGroupDepth => f.write_str("OSD data map group_width is non-zero with zero group_depth"),
            Self::UnknownRaidAlgorithm(v) => write!(f, "unknown OSD RAID algorithm {v}"),
            Self::InsufficientStripeWidth => f.write_str("OSD stripe width is too small for the RAID algorithm"),
            Self::Overflow => f.write_str("OSD object offset overflowed u64"),
        }
    }
}

impl std::error::Error for OsdMapError {}

/// Where a file offset maps onto OSD component objects (RFC 5664 sec. 5.3–5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsdLocation {
    /// First physical component index (`RC_0 = C * (mirror_cnt + 1)`). The
    /// mirrored replicas occupy `first_component .. first_component + mirror_count`.
    pub first_component: u32,
    /// Number of mirrored replicas (`mirror_cnt + 1`).
    pub mirror_count: u32,
    /// Byte offset within each replica component object.
    pub object_offset: u64,
    /// Contiguous bytes remaining in this stripe unit from `object_offset`.
    pub remaining_in_stripe_unit: u64,
}

impl OsdDataMap4 {
    /// Validate this data map per RFC 5664 sec. 5.1–5.4.
    ///
    /// # Errors
    ///
    /// Returns [`OsdMapError`] when any structural invariant is violated.
    pub fn validate(&self) -> Result<(), OsdMapError> {
        let _params = self.checked_params()?;
        Ok(())
    }

    fn checked_params(&self) -> Result<(u32, u32, u32, u32), OsdMapError> {
        if self.stripe_unit == 0 {
            return Err(OsdMapError::ZeroStripeUnit);
        }
        if self.num_comps == 0 {
            return Err(OsdMapError::InvalidComponentCount);
        }
        let mirrors = self.mirror_cnt.checked_add(1).ok_or(OsdMapError::Overflow)?;
        if !self.num_comps.is_multiple_of(mirrors) {
            return Err(OsdMapError::InvalidComponentCount);
        }
        let logical_comps = self.num_comps / mirrors;
        let width = if self.group_width > 0 {
            if self.group_depth == 0 {
                return Err(OsdMapError::ZeroGroupDepth);
            }
            if !logical_comps.is_multiple_of(self.group_width) {
                return Err(OsdMapError::InvalidComponentCount);
            }
            self.group_width
        } else {
            logical_comps
        };
        let parity = match self.raid_algorithm {
            PNFS_OSD_RAID_0 => 0,
            PNFS_OSD_RAID_4 | PNFS_OSD_RAID_5 => 1,
            PNFS_OSD_RAID_PQ => 2,
            other => return Err(OsdMapError::UnknownRaidAlgorithm(other)),
        };
        let data_width = width.checked_sub(parity).filter(|&dw| dw > 0).ok_or(OsdMapError::InsufficientStripeWidth)?;
        Ok((mirrors, logical_comps, width, data_width))
    }

    /// Map `file_offset` to component indices and object offset following
    /// RFC 5664 sec. 5.3–5.4 (simple striping, nested striping, mirroring,
    /// and RAID 0 / RAID 4 / RAID 5 / RAID PQ).
    ///
    /// # Errors
    ///
    /// Returns [`OsdMapError`] when the data map is invalid or the offset
    /// overflows.
    pub fn locate(&self, file_offset: u64) -> Result<OsdLocation, OsdMapError> {
        let (mirrors, logical_comps, width, data_width) = self.checked_params()?;
        let su = u128::from(self.stripe_unit);
        let within_unit = file_offset % self.stripe_unit;
        let data_unit_idx = u128::from(file_offset / self.stripe_unit);
        let data_stripe = data_unit_idx / u128::from(data_width);
        let unit_in_stripe = data_unit_idx % u128::from(data_width);

        let (group_base, stripe_in_comp) = if let Some(groups) = logical_comps.checked_div(self.group_width) {
            let gd = u128::from(self.group_depth);
            let total_groups = u128::from(groups);
            let stripes_per_major = gd * total_groups;
            let major = data_stripe / stripes_per_major;
            let rem = data_stripe % stripes_per_major;
            let group_idx = rem / gd;
            let minor = rem % gd;
            (group_idx * u128::from(self.group_width), major * gd + minor)
        } else {
            (0u128, data_stripe)
        };

        let w = u128::from(width);
        let col = if self.raid_algorithm == PNFS_OSD_RAID_5 {
            // Left-symmetric rotated parity (RFC 5664 sec. 5.4.3).
            let parity_col = w - 1 - (stripe_in_comp % w);
            (parity_col + 1 + unit_in_stripe) % w
        } else {
            // RAID 0, RAID 4, RAID PQ place data in columns 0..data_width.
            unit_in_stripe
        };

        let logical_comp = group_base + col;
        let first_component = u32::try_from(logical_comp * u128::from(mirrors)).map_err(|_| OsdMapError::Overflow)?;
        let object_offset = u64::try_from(stripe_in_comp * su + u128::from(within_unit)).map_err(|_| OsdMapError::Overflow)?;
        Ok(OsdLocation { first_component, mirror_count: mirrors, object_offset, remaining_in_stripe_unit: self.stripe_unit - within_unit })
    }
}

impl OsdLayout4 {
    /// Look up the credential for global component index `comp_index`,
    /// accounting for `comps_index` (RFC 5664 sec. 5.2).
    #[must_use]
    pub fn component_for(&self, comp_index: u32) -> Option<&OsdObjectCred4> {
        let rel = comp_index.checked_sub(self.comps_index)?;
        self.components.get(rel as usize)
    }

    /// Locate `file_offset` and return its object offset, remaining bytes in
    /// the stripe unit, and the replica credentials present in this layout.
    ///
    /// # Errors
    ///
    /// As [`OsdDataMap4::locate`].
    pub fn locate_components(&self, file_offset: u64) -> Result<(OsdLocation, Vec<Option<&OsdObjectCred4>>), OsdMapError> {
        let loc = self.map.locate(file_offset)?;
        let mut creds = Vec::with_capacity(loc.mirror_count as usize);
        for i in 0..loc.mirror_count {
            let idx = loc.first_component.checked_add(i).ok_or(OsdMapError::Overflow)?;
            creds.push(self.component_for(idx));
        }
        Ok((loc, creds))
    }
}

/// How an OSD names itself (`pnfs_osd_targetid4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsdTargetId4 {
    /// No name (`OBJ_TARGET_ANON`, 1), or a type the RFC does not define:
    /// either way the arm is void.
    Anonymous(u32),
    /// A SCSI name string (`OBJ_TARGET_SCSI_NAME`, 2).
    ScsiName(String),
    /// A SCSI device identifier (`OBJ_TARGET_SCSI_DEVICE_ID`, 3).
    ScsiDeviceId(Vec<u8>),
}

/// One object storage device (`pnfs_osd_deviceaddr4`), the `da_addr_body`
/// of an object-layout device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsdDeviceAddr4 {
    /// The device's name.
    pub targetid: OsdTargetId4,
    /// The device's network address, if it has one (`pnfs_osd_targetaddr4`).
    pub targetaddr: Option<Netaddr4>,
    /// The logical unit number.
    pub lun: [u8; 8],
    /// The OSD system ID, which identifies the device whatever its address.
    pub systemid: Vec<u8>,
    /// Credentials for the device's root object.
    pub root_obj_cred: OsdObjectCred4,
    /// The device's name for itself.
    pub osdname: Vec<u8>,
}

/// What a client reports with LAYOUTCOMMIT (`pnfs_osd_layoutupdate4`), the
/// `lou_body` for an object layout.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OsdLayoutUpdate4 {
    /// Change in space used, in bytes, if the client knows it
    /// (`pnfs_osd_deltaspaceused4`).
    pub delta_space_used: Option<i64>,
    /// The client saw I/O errors and will report them on LAYOUTRETURN.
    pub ioerr_flag: bool,
}

/// One I/O error on a component (`pnfs_osd_ioerr4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsdIoErr4 {
    /// The component.
    pub component: OsdObjId4,
    /// Offset of the failed I/O within the component.
    pub comp_offset: u64,
    /// Its length.
    pub comp_length: u64,
    /// True for a write, false for a read.
    pub iswrite: bool,
    /// What went wrong: 1 I/O error, 2 not found, 3 no space, 4 bad
    /// credential, 5 no access, 6 unreachable, 7 resource
    /// (`pnfs_osd_errno4`).
    pub errno: u32,
}

/// What a client reports when returning an object layout
/// (`pnfs_osd_layoutreturn4`), the `lrf_body` of the LAYOUTRETURN.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OsdLayoutReturn4 {
    /// The errors seen.
    pub ioerr_report: Vec<OsdIoErr4>,
}

/// Preferences for how a new file is laid out (`pnfs_osd_layouthint4`),
/// the `loh_body` of an object-layout hint. Each is present when the
/// client has a preference.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OsdLayoutHint4 {
    /// Most component objects.
    pub max_comps: Option<u32>,
    /// Stripe unit size, in bytes.
    pub stripe_unit: Option<u64>,
    /// Devices per RAID group.
    pub group_width: Option<u32>,
    /// Stripes per group.
    pub group_depth: Option<u32>,
    /// Mirrors beyond the first.
    pub mirror_cnt: Option<u32>,
    /// The RAID algorithm.
    pub raid_algorithm: Option<u32>,
}

impl XdrEncode for OsdObjId4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.fixed(&self.device);
        e.u64(self.partition);
        e.u64(self.object);
    }
}

impl XdrDecode for OsdObjId4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { device: d.fixed()?, partition: d.u64()?, object: d.u64()? })
    }
}

impl XdrEncode for OsdObjectCred4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.enc(&self.object);
        e.u32(self.osd_version);
        e.u32(self.cap_key_sec);
        e.opaque(&self.capability_key);
        e.opaque(&self.capability);
    }
}

impl XdrDecode for OsdObjectCred4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { object: d.dec()?, osd_version: d.u32()?, cap_key_sec: d.u32()?, capability_key: d.opaque()?, capability: d.opaque()? })
    }
}

impl XdrEncode for OsdDataMap4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.num_comps);
        e.u64(self.stripe_unit);
        e.u32(self.group_width);
        e.u32(self.group_depth);
        e.u32(self.mirror_cnt);
        e.u32(self.raid_algorithm);
    }
}

impl XdrDecode for OsdDataMap4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { num_comps: d.u32()?, stripe_unit: d.u64()?, group_width: d.u32()?, group_depth: d.u32()?, mirror_cnt: d.u32()?, raid_algorithm: d.u32()? })
    }
}

impl XdrEncode for OsdLayout4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.enc(&self.map);
        e.u32(self.comps_index);
        e.enc_list(&self.components);
    }
}

impl XdrDecode for OsdLayout4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { map: d.dec()?, comps_index: d.u32()?, components: d.dec_list()? })
    }
}

impl XdrEncode for OsdTargetId4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        match self {
            Self::Anonymous(kind) => {
                // Discriminants 2 and 3 carry payloads in XDR; refuse to emit
                // a truncated union arm.
                if *kind == OBJ_TARGET_SCSI_NAME || *kind == OBJ_TARGET_SCSI_DEVICE_ID {
                    e.fail(onc_xdr::Error::InvalidEnumValue(*kind));
                } else {
                    e.u32(*kind);
                }
            },
            Self::ScsiName(name) => {
                e.u32(OBJ_TARGET_SCSI_NAME);
                e.string(name);
            },
            Self::ScsiDeviceId(id) => {
                e.u32(OBJ_TARGET_SCSI_DEVICE_ID);
                e.opaque(id);
            },
        }
    }
}

impl XdrDecode for OsdTargetId4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(match d.u32()? {
            OBJ_TARGET_SCSI_NAME => Self::ScsiName(d.string()?),
            OBJ_TARGET_SCSI_DEVICE_ID => Self::ScsiDeviceId(d.opaque()?),
            other => Self::Anonymous(other),
        })
    }
}

impl XdrEncode for OsdDeviceAddr4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.enc(&self.targetid);
        e.option(self.targetaddr.as_ref(), Enc::enc);
        e.fixed(&self.lun);
        e.opaque(&self.systemid);
        e.enc(&self.root_obj_cred);
        e.opaque(&self.osdname);
    }
}

impl XdrDecode for OsdDeviceAddr4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { targetid: d.dec()?, targetaddr: d.option(Dec::dec)?, lun: d.fixed()?, systemid: d.opaque()?, root_obj_cred: d.dec()?, osdname: d.opaque()? })
    }
}

impl XdrEncode for OsdLayoutUpdate4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.option(self.delta_space_used.as_ref(), |e, delta| e.i64(*delta));
        e.bool(self.ioerr_flag);
    }
}

impl XdrDecode for OsdLayoutUpdate4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { delta_space_used: d.option(Dec::i64)?, ioerr_flag: d.bool()? })
    }
}

impl XdrEncode for OsdIoErr4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.enc(&self.component);
        e.u64(self.comp_offset);
        e.u64(self.comp_length);
        e.bool(self.iswrite);
        e.u32(self.errno);
    }
}

impl XdrDecode for OsdIoErr4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { component: d.dec()?, comp_offset: d.u64()?, comp_length: d.u64()?, iswrite: d.bool()?, errno: d.u32()? })
    }
}

impl XdrEncode for OsdLayoutReturn4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.enc_list(&self.ioerr_report);
    }
}

impl XdrDecode for OsdLayoutReturn4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { ioerr_report: d.dec_list()? })
    }
}

impl XdrEncode for OsdLayoutHint4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        // Six unions on a bool: the wire form of optional data.
        e.option(self.max_comps.as_ref(), |e, v| e.u32(*v));
        e.option(self.stripe_unit.as_ref(), |e, v| e.u64(*v));
        e.option(self.group_width.as_ref(), |e, v| e.u32(*v));
        e.option(self.group_depth.as_ref(), |e, v| e.u32(*v));
        e.option(self.mirror_cnt.as_ref(), |e, v| e.u32(*v));
        e.option(self.raid_algorithm.as_ref(), |e, v| e.u32(*v));
    }
}

impl XdrDecode for OsdLayoutHint4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { max_comps: d.option(Dec::u32)?, stripe_unit: d.option(Dec::u64)?, group_width: d.option(Dec::u32)?, group_depth: d.option(Dec::u32)?, mirror_cnt: d.option(Dec::u32)?, raid_algorithm: d.option(Dec::u32)? })
    }
}

body_codec!(OsdLayout4, OsdDeviceAddr4, OsdLayoutUpdate4, OsdLayoutReturn4, OsdLayoutHint4);

#[cfg(test)]
mod tests {
    use super::*;

    fn cred() -> OsdObjectCred4 {
        OsdObjectCred4 { object: OsdObjId4 { device: [1; 16], partition: 2, object: 3 }, osd_version: 2, cap_key_sec: 0, capability_key: vec![4; 20], capability: vec![5; 80] }
    }

    #[test]
    fn bodies_round_trip() {
        let layout = OsdLayout4 { map: OsdDataMap4 { num_comps: 3, stripe_unit: 65536, group_width: 0, group_depth: 0, mirror_cnt: 0, raid_algorithm: 3 }, comps_index: 0, components: vec![cred(), cred()] };
        assert_eq!(OsdLayout4::decode_body(&layout.encode_body().unwrap()).unwrap(), layout);

        for targetid in [OsdTargetId4::Anonymous(1), OsdTargetId4::ScsiName("iqn.2004-01.example:osd".to_owned()), OsdTargetId4::ScsiDeviceId(vec![1, 2, 3])] {
            for targetaddr in [None, Some(Netaddr4 { netid: "tcp".to_owned(), addr: "192.0.2.9.12.188".to_owned() })] {
                let device = OsdDeviceAddr4 { targetid: targetid.clone(), targetaddr, lun: [0, 1, 0, 0, 0, 0, 0, 0], systemid: vec![7; 20], root_obj_cred: cred(), osdname: b"osd0".to_vec() };
                assert_eq!(OsdDeviceAddr4::decode_body(&device.encode_body().unwrap()).unwrap(), device);
            }
        }

        for update in [OsdLayoutUpdate4 { delta_space_used: Some(-4096), ioerr_flag: true }, OsdLayoutUpdate4::default()] {
            assert_eq!(OsdLayoutUpdate4::decode_body(&update.encode_body().unwrap()).unwrap(), update);
        }

        let ret = OsdLayoutReturn4 { ioerr_report: vec![OsdIoErr4 { component: cred().object, comp_offset: 1, comp_length: 2, iswrite: true, errno: 3 }] };
        assert_eq!(OsdLayoutReturn4::decode_body(&ret.encode_body().unwrap()).unwrap(), ret);

        for hint in [OsdLayoutHint4::default(), OsdLayoutHint4 { max_comps: Some(8), stripe_unit: Some(65536), group_width: Some(4), group_depth: Some(2), mirror_cnt: Some(1), raid_algorithm: Some(3) }] {
            assert_eq!(OsdLayoutHint4::decode_body(&hint.encode_body().unwrap()).unwrap(), hint);
        }
    }

    #[test]
    fn target_id_refuses_corrupt_anonymous_discriminants() {
        for bad in [OBJ_TARGET_SCSI_NAME, OBJ_TARGET_SCSI_DEVICE_ID] {
            let dev = OsdDeviceAddr4 { targetid: OsdTargetId4::Anonymous(bad), targetaddr: None, lun: [0; 8], systemid: vec![], root_obj_cred: cred(), osdname: vec![] };
            assert!(dev.encode_body().is_err(), "discriminant {bad} must not encode as void");
        }
    }

    /// Verifies RFC 5664 sec. 5.3.1 (simple), 5.3.2 (nested), 5.3.3 (mirroring),
    /// and 5.4.2–5.4.4 (RAID 4 / RAID 5 / RAID PQ) worked examples.
    #[test]
    fn data_map_locate_matches_rfc5664_worked_examples() {
        // Sec. 5.3.1: 4 devices, stripe_unit 4096, RAID 0.
        let simple = OsdDataMap4 { num_comps: 4, stripe_unit: 4096, group_width: 0, group_depth: 0, mirror_cnt: 0, raid_algorithm: PNFS_OSD_RAID_0 };
        for (offset, comp, obj_off) in [(0u64, 0u32, 0u64), (4096, 1, 0), (9000, 2, 808), (132_000, 0, 33_696)] {
            let loc = simple.locate(offset).unwrap();
            assert_eq!((loc.first_component, loc.object_offset), (comp, obj_off), "simple offset {offset}");
        }

        // Sec. 5.3.2: 100 devices, stripe_unit 1 MiB, group_width 10, group_depth 50.
        let mib = 1024 * 1024;
        let nested = OsdDataMap4 { num_comps: 100, stripe_unit: mib, group_width: 10, group_depth: 50, mirror_cnt: 0, raid_algorithm: PNFS_OSD_RAID_0 };
        for (offset, comp, obj_off) in [(0, 0, 0), (27 * mib, 7, 2 * mib), (7232 * mib, 42, 73 * mib)] {
            let loc = nested.locate(offset).unwrap();
            assert_eq!((loc.first_component, loc.object_offset), (comp, obj_off), "nested offset {offset}");
        }

        // Sec. 5.3.3: 2-way mirroring over 4 logical components (8 physical).
        let mirrored = OsdDataMap4 { num_comps: 8, stripe_unit: 4096, group_width: 0, group_depth: 0, mirror_cnt: 1, raid_algorithm: PNFS_OSD_RAID_0 };
        let loc = mirrored.locate(4096).unwrap();
        assert_eq!((loc.first_component, loc.mirror_count, loc.object_offset), (2, 2, 0));

        // Sec. 5.4.3: 4-component RAID 5 left-symmetric rotation diagram:
        // stripe 0: 0 1 2 P; stripe 1: 4 5 P 3; stripe 2: 8 P 6 7; stripe 3: P 9 a b
        let raid5 = OsdDataMap4 { num_comps: 4, stripe_unit: 4096, group_width: 0, group_depth: 0, mirror_cnt: 0, raid_algorithm: PNFS_OSD_RAID_5 };
        let expected_cols: [u32; 12] = [0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3];
        for (unit, want_col) in expected_cols.into_iter().enumerate() {
            let loc = raid5.locate((unit as u64) * 4096).unwrap();
            assert_eq!((loc.first_component, loc.object_offset), (want_col, ((unit / 3) as u64) * 4096), "RAID 5 unit {unit}");
        }

        // Sec. 5.4.4: 4-component RAID PQ (2 data, 2 parity) + non-zero comps_index lookup.
        let raid_pq = OsdDataMap4 { num_comps: 4, stripe_unit: 4096, group_width: 0, group_depth: 0, mirror_cnt: 0, raid_algorithm: PNFS_OSD_RAID_PQ };
        assert_eq!(raid_pq.locate(8192).unwrap().object_offset, 4096);
        let layout = OsdLayout4 { map: raid_pq, comps_index: 1, components: vec![cred()] };
        let (loc, creds) = layout.locate_components(4096).unwrap();
        assert_eq!(loc.first_component, 1);
        assert!(creds[0].is_some());
        assert!(layout.component_for(0).is_none());
    }
}
