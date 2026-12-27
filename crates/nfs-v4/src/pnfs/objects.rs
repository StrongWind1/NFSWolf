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
use crate::xdr::{Dec, Enc, XdrDecode, XdrEncode};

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
            Self::Anonymous(kind) => e.u32(*kind),
            Self::ScsiName(name) => {
                e.u32(2);
                e.string(name);
            },
            Self::ScsiDeviceId(id) => {
                e.u32(3);
                e.opaque(id);
            },
        }
    }
}

impl XdrDecode for OsdTargetId4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(match d.u32()? {
            2 => Self::ScsiName(d.string()?),
            3 => Self::ScsiDeviceId(d.opaque()?),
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
}
