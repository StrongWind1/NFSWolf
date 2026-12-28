//! Every pNFS layout-type body, against the XDR of the RFC that defines it.
//!
//! For each body type the oracle generates a value, the crate decodes it and
//! every field is compared at its RFC path; the crate then encodes what it
//! decoded and the bytes must be the oracle's.

use nfs_v4::pnfs::{block, files, flexfiles, objects, scsi};
use nfs_v4::wire::{AttrRequest, Fattr4, Netaddr4, NfsTime4, Stateid4};
use nfs_v4::wire_v42::{DeviceError4, IoInfo4};

use crate::oracle::{Vector, spec};

fn sid(v: &Vector, path: &str) -> Stateid4 {
    Stateid4 { seqid: v.u32(&format!("{path}.seqid")), other: v.fixed(&format!("{path}.other")) }
}

fn time(v: &Vector, path: &str) -> NfsTime4 {
    NfsTime4 { seconds: v.i64(&format!("{path}.seconds")), nseconds: v.u32(&format!("{path}.nseconds")) }
}

fn netaddr(v: &Vector, path: &str) -> Netaddr4 {
    Netaddr4 { netid: v.string(&format!("{path}.na_r_netid")), addr: v.string(&format!("{path}.na_r_addr")) }
}

fn netaddrs(v: &Vector, path: &str) -> Vec<Netaddr4> {
    (0..v.len(path)).map(|i| netaddr(v, &format!("{path}[{i}]"))).collect()
}

fn opaques(v: &Vector, path: &str) -> Vec<Vec<u8>> {
    (0..v.len(path)).map(|i| v.bytes(&format!("{path}[{i}]"))).collect()
}

// ---------------------------------------------------------------------------
// NFSv4.1 files (RFC 8881 sec. 13)
// ---------------------------------------------------------------------------

#[test]
fn file_layout() {
    let v = spec().generate("nfsv4_1_file_layout4", &[("nfl_fh_list.#", "3")]);
    let got = files::FileLayout4::decode_body(&v.bytes).unwrap();
    assert_eq!(got.deviceid, v.fixed::<16>("nfl_deviceid"));
    assert_eq!(got.util, v.u32("nfl_util"));
    assert_eq!(got.first_stripe_index, v.u32("nfl_first_stripe_index"));
    assert_eq!(got.pattern_offset, v.u64("nfl_pattern_offset"));
    assert_eq!(got.fh_list, opaques(&v, "nfl_fh_list"));
    v.finish();
    v.assert_encoding(&got.encode_body().unwrap());
}

#[test]
fn file_layout_device_address() {
    let v = spec().generate("nfsv4_1_file_layout_ds_addr4", &[("nflda_stripe_indices.#", "4"), ("nflda_multipath_ds_list.#", "3"), ("nflda_multipath_ds_list[1].#", "1")]);
    let got = files::FileLayoutDsAddr4::decode_body(&v.bytes).unwrap();
    assert_eq!(got.stripe_indices, v.words("nflda_stripe_indices"));
    assert_eq!(got.multipath_ds_list.len(), v.len("nflda_multipath_ds_list"));
    for (i, list) in got.multipath_ds_list.iter().enumerate() {
        assert_eq!(list, &netaddrs(&v, &format!("nflda_multipath_ds_list[{i}]")));
    }
    assert_eq!(got.multipath_ds_list[1].len(), 1);
    v.finish();
    v.assert_encoding(&got.encode_body().unwrap());
}

#[test]
fn file_layout_hint() {
    let v = spec().generate("nfsv4_1_file_layouthint4", &[]);
    let got = files::FileLayoutHint4::decode_body(&v.bytes).unwrap();
    assert_eq!((got.care, got.util, got.stripe_count), (v.u32("nflh_care"), v.u32("nflh_util"), v.u32("nflh_stripe_count")));
    v.finish();
    v.assert_encoding(&got.encode_body().unwrap());
}

/// The flag and mask constants are the RFC's.
#[test]
fn file_layout_constants() {
    let s = spec();
    for (name, value) in [
        ("NFL4_UFLG_MASK", files::NFL4_UFLG_MASK),
        ("NFL4_UFLG_DENSE", files::NFL4_UFLG_DENSE),
        ("NFL4_UFLG_COMMIT_THRU_MDS", files::NFL4_UFLG_COMMIT_THRU_MDS),
        ("NFL42_UFLG_IO_ADVISE_THRU_MDS", files::NFL42_UFLG_IO_ADVISE_THRU_MDS),
        ("NFL4_UFLG_STRIPE_UNIT_SIZE_MASK", files::NFL4_UFLG_STRIPE_UNIT_SIZE_MASK),
        ("NFLH4_CARE_DENSE", files::NFLH4_CARE_DENSE),
        ("NFLH4_CARE_COMMIT_THRU_MDS", files::NFLH4_CARE_COMMIT_THRU_MDS),
        ("NFL42_CARE_IO_ADVISE_THRU_MDS", files::NFL42_CARE_IO_ADVISE_THRU_MDS),
        ("NFLH4_CARE_STRIPE_UNIT_SIZE", files::NFLH4_CARE_STRIPE_UNIT_SIZE),
        ("NFLH4_CARE_STRIPE_COUNT", files::NFLH4_CARE_STRIPE_COUNT),
        ("FF_FLAGS_NO_LAYOUTCOMMIT", flexfiles::FF_FLAGS_NO_LAYOUTCOMMIT),
        ("FF_FLAGS_NO_IO_THRU_MDS", flexfiles::FF_FLAGS_NO_IO_THRU_MDS),
        ("FF_FLAGS_NO_READ_IO", flexfiles::FF_FLAGS_NO_READ_IO),
        ("FF_FLAGS_WRITE_ONE_MIRROR", flexfiles::FF_FLAGS_WRITE_ONE_MIRROR),
        ("PS_CODE_SET_BINARY", scsi::PS_CODE_SET_BINARY),
        ("PS_CODE_SET_ASCII", scsi::PS_CODE_SET_ASCII),
        ("PS_CODE_SET_UTF8", scsi::PS_CODE_SET_UTF8),
        ("PS_DESIGNATOR_T10", scsi::PS_DESIGNATOR_T10),
        ("PS_DESIGNATOR_EUI64", scsi::PS_DESIGNATOR_EUI64),
        ("PS_DESIGNATOR_NAA", scsi::PS_DESIGNATOR_NAA),
        ("PS_DESIGNATOR_NAME", scsi::PS_DESIGNATOR_NAME),
    ] {
        assert_eq!(s.constant(name), i128::from(value), "{name}");
    }
    assert_eq!(s.constant("PNFS_BLOCK_MAX_SIG_COMP"), block::PNFS_BLOCK_MAX_SIG_COMP as i128);
}

// ---------------------------------------------------------------------------
// Flexible files (RFC 8435, RFC 9766)
// ---------------------------------------------------------------------------

fn check_data_server(v: &Vector, path: &str, got: &flexfiles::FfDataServer4) {
    assert_eq!(got.deviceid, v.fixed::<16>(&format!("{path}.ffds_deviceid")));
    assert_eq!(got.efficiency, v.u32(&format!("{path}.ffds_efficiency")));
    assert_eq!(got.stateid, sid(v, &format!("{path}.ffds_stateid")));
    assert_eq!(got.fh_vers, opaques(v, &format!("{path}.ffds_fh_vers")));
    assert_eq!(got.user, v.string(&format!("{path}.ffds_user")));
    assert_eq!(got.group, v.string(&format!("{path}.ffds_group")));
}

#[test]
fn flex_files_layout() {
    let v = spec().generate("ff_layout4", &[("ffl_mirrors.#", "2"), ("ffl_mirrors[1].ffm_data_servers.#", "3")]);
    let got = flexfiles::FfLayout4::decode_body(&v.bytes).unwrap();
    assert_eq!(got.stripe_unit, v.u64("ffl_stripe_unit"));
    assert_eq!(got.flags, v.u32("ffl_flags"));
    assert_eq!(got.stats_collect_hint, v.u32("ffl_stats_collect_hint"));
    assert_eq!(got.mirrors.len(), v.len("ffl_mirrors"));
    for (i, mirror) in got.mirrors.iter().enumerate() {
        let m = format!("ffl_mirrors[{i}].ffm_data_servers");
        assert_eq!(mirror.data_servers.len(), v.len(&m));
        for (j, ds) in mirror.data_servers.iter().enumerate() {
            check_data_server(&v, &format!("{m}[{j}]"), ds);
        }
    }
    assert_eq!(got.mirrors[1].data_servers.len(), 3);
    v.finish();
    v.assert_encoding(&got.encode_body().unwrap());
}

#[test]
fn flex_files_device_address() {
    let v = spec().generate("ff_device_addr4", &[("ffda_versions.#", "3")]);
    let got = flexfiles::FfDeviceAddr4::decode_body(&v.bytes).unwrap();
    assert_eq!(got.netaddrs, netaddrs(&v, "ffda_netaddrs"));
    assert_eq!(got.versions.len(), v.len("ffda_versions"));
    for (i, ver) in got.versions.iter().enumerate() {
        let p = format!("ffda_versions[{i}]");
        assert_eq!(ver.version, v.u32(&format!("{p}.ffdv_version")));
        assert_eq!(ver.minorversion, v.u32(&format!("{p}.ffdv_minorversion")));
        assert_eq!(ver.rsize, v.u32(&format!("{p}.ffdv_rsize")));
        assert_eq!(ver.wsize, v.u32(&format!("{p}.ffdv_wsize")));
        assert_eq!(ver.tightly_coupled, v.bool(&format!("{p}.ffdv_tightly_coupled")));
    }
    v.finish();
    v.assert_encoding(&got.encode_body().unwrap());
}

fn check_latency(v: &Vector, path: &str, got: &flexfiles::FfIoLatency4) {
    assert_eq!(got.ops_requested, v.u64(&format!("{path}.ffil_ops_requested")));
    assert_eq!(got.bytes_requested, v.u64(&format!("{path}.ffil_bytes_requested")));
    assert_eq!(got.ops_completed, v.u64(&format!("{path}.ffil_ops_completed")));
    assert_eq!(got.bytes_completed, v.u64(&format!("{path}.ffil_bytes_completed")));
    assert_eq!(got.bytes_not_delivered, v.u64(&format!("{path}.ffil_bytes_not_delivered")));
    assert_eq!(got.total_busy_time, time(v, &format!("{path}.ffil_total_busy_time")));
    assert_eq!(got.aggregate_completion_time, time(v, &format!("{path}.ffil_aggregate_completion_time")));
}

fn check_layoutupdate(v: &Vector, path: &str, got: &flexfiles::FfLayoutUpdate4) {
    let at = |f: &str| if path.is_empty() { f.to_owned() } else { format!("{path}.{f}") };
    assert_eq!(got.addr, netaddr(v, &at("ffl_addr")));
    assert_eq!(got.fhandle, v.bytes(&at("ffl_fhandle")));
    check_latency(v, &at("ffl_read"), &got.read);
    check_latency(v, &at("ffl_write"), &got.write);
    assert_eq!(got.duration, time(v, &at("ffl_duration")));
    assert_eq!(got.local, v.bool(&at("ffl_local")));
}

#[test]
fn flex_files_layout_update() {
    let v = spec().generate("ff_layoutupdate4", &[]);
    let got = flexfiles::FfLayoutUpdate4::decode_body(&v.bytes).unwrap();
    check_layoutupdate(&v, "", &got);
    v.finish();
    v.assert_encoding(&got.encode_body().unwrap());
}

#[test]
fn flex_files_layout_return() {
    let v = spec().generate("ff_layoutreturn4", &[]);
    let got = flexfiles::FfLayoutReturn4::decode_body(&v.bytes).unwrap();
    assert_eq!(got.ioerr_report.len(), v.len("fflr_ioerr_report"));
    for (i, err) in got.ioerr_report.iter().enumerate() {
        let p = format!("fflr_ioerr_report[{i}]");
        assert_eq!(err.offset, v.u64(&format!("{p}.ffie_offset")));
        assert_eq!(err.length, v.u64(&format!("{p}.ffie_length")));
        assert_eq!(err.stateid, sid(&v, &format!("{p}.ffie_stateid")));
        let want: Vec<DeviceError4> = (0..v.len(&format!("{p}.ffie_errors")))
            .map(|j| {
                let e = format!("{p}.ffie_errors[{j}]");
                DeviceError4 { deviceid: v.fixed(&format!("{e}.de_deviceid")), status: v.u32(&format!("{e}.de_status")), opnum: v.u32(&format!("{e}.de_opnum")) }
            })
            .collect();
        assert_eq!(err.errors, want);
    }
    assert_eq!(got.iostats_report.len(), v.len("fflr_iostats_report"));
    for (i, stats) in got.iostats_report.iter().enumerate() {
        let p = format!("fflr_iostats_report[{i}]");
        assert_eq!(stats.offset, v.u64(&format!("{p}.ffis_offset")));
        assert_eq!(stats.length, v.u64(&format!("{p}.ffis_length")));
        assert_eq!(stats.stateid, sid(&v, &format!("{p}.ffis_stateid")));
        let io = |name: &str| IoInfo4 { count: v.u64(&format!("{p}.{name}.ii_count")), bytes: v.u64(&format!("{p}.{name}.ii_bytes")) };
        assert_eq!(stats.read, io("ffis_read"));
        assert_eq!(stats.write, io("ffis_write"));
        assert_eq!(stats.deviceid, v.fixed::<16>(&format!("{p}.ffis_deviceid")));
        check_layoutupdate(&v, &format!("{p}.ffis_layoutupdate"), &stats.layoutupdate);
    }
    v.finish();
    v.assert_encoding(&got.encode_body().unwrap());
}

#[test]
fn flex_files_layout_hint() {
    for valid in ["TRUE", "FALSE"] {
        let v = spec().generate("ff_layouthint4", &[("fflh_mirrors_hint.ffmc_valid", valid)]);
        let got = flexfiles::FfLayoutHint4::decode_body(&v.bytes).unwrap();
        let want = v.bool("fflh_mirrors_hint.ffmc_valid").then(|| v.u32("fflh_mirrors_hint.ffmc_mirrors"));
        assert_eq!(got.mirrors, want);
        v.finish();
        v.assert_encoding(&got.encode_body().unwrap());
    }
}

/// RFC 9766's `LAYOUT_WCC` payload, with a real attribute set in one entry.
#[test]
fn flex_files_layout_wcc() {
    // size (4) = 0x1000, then nothing else.
    let attrs = "fflw_mirrors[0].ffmw_data_servers[0].ffdsw_attributes";
    let v = spec().generate("ff_layout_wcc4", &[(&format!("{attrs}.attrmask.#"), "1"), (&format!("{attrs}.attrmask[0]"), "=0x10"), (&format!("{attrs}.attr_vals"), "hex:0000000000001000")]);
    let got = flexfiles::FfLayoutWcc4::decode_body(&v.bytes).unwrap();
    assert_eq!(got.mirrors.len(), v.len("fflw_mirrors"));
    for (i, mirror) in got.mirrors.iter().enumerate() {
        let m = format!("fflw_mirrors[{i}].ffmw_data_servers");
        assert_eq!(mirror.data_servers.len(), v.len(&m));
        for (j, ds) in mirror.data_servers.iter().enumerate() {
            let p = format!("{m}[{j}]");
            assert_eq!(ds.deviceid, v.fixed::<16>(&format!("{p}.ffdsw_deviceid")));
            assert_eq!(ds.stateid, sid(&v, &format!("{p}.ffdsw_stateid")));
            assert_eq!(ds.fh_vers, opaques(&v, &format!("{p}.ffdsw_fh_vers")));
            let want = Fattr4 { bitmap: AttrRequest { words: v.words(&format!("{p}.ffdsw_attributes.attrmask")) }, attrvals: v.bytes(&format!("{p}.ffdsw_attributes.attr_vals")) };
            assert_eq!(ds.attributes, want);
        }
    }
    assert_eq!(got.mirrors[0].data_servers[0].attributes.attrs().unwrap(), [nfs_v4::attr::Attr4::Size(0x1000)]);
    v.finish();
    v.assert_encoding(&got.encode_body().unwrap());
}

// ---------------------------------------------------------------------------
// Block volumes (RFC 5663)
// ---------------------------------------------------------------------------

#[test]
fn block_device_address_with_every_volume_type() {
    let v = spec().generate("pnfs_block_deviceaddr4", &[("bda_volumes.#", "4"), ("bda_volumes[0].type", "PNFS_BLOCK_VOLUME_SIMPLE"), ("bda_volumes[1].type", "PNFS_BLOCK_VOLUME_SLICE"), ("bda_volumes[2].type", "PNFS_BLOCK_VOLUME_CONCAT"), ("bda_volumes[3].type", "PNFS_BLOCK_VOLUME_STRIPE")]);
    let got = block::BlockDeviceAddr4::decode_body(&v.bytes).unwrap();
    assert_eq!(got.volumes.len(), v.len("bda_volumes"));
    for (i, vol) in got.volumes.iter().enumerate() {
        let p = format!("bda_volumes[{i}]");
        match (v.u32(&format!("{p}.type")), vol) {
            (0, block::BlockVolume4::Simple { signature }) => {
                let s = format!("{p}.bv_simple_info.bsv_ds");
                assert_eq!(signature.len(), v.len(&s));
                for (j, comp) in signature.iter().enumerate() {
                    assert_eq!(comp.sig_offset, v.i64(&format!("{s}[{j}].bsc_sig_offset")));
                    assert_eq!(comp.contents, v.bytes(&format!("{s}[{j}].bsc_contents")));
                }
            },
            (1, block::BlockVolume4::Slice { start, length, volume }) => {
                let s = format!("{p}.bv_slice_info");
                assert_eq!((*start, *length, *volume), (v.u64(&format!("{s}.bsv_start")), v.u64(&format!("{s}.bsv_length")), v.u32(&format!("{s}.bsv_volume"))));
            },
            (2, block::BlockVolume4::Concat { volumes }) => assert_eq!(volumes, &v.words(&format!("{p}.bv_concat_info.bcv_volumes"))),
            (3, block::BlockVolume4::Stripe { stripe_unit, volumes }) => {
                let s = format!("{p}.bv_stripe_info");
                assert_eq!(*stripe_unit, v.u64(&format!("{s}.bsv_stripe_unit")));
                assert_eq!(volumes, &v.words(&format!("{s}.bsv_volumes")));
            },
            (kind, got) => panic!("volume type {kind} decoded as {got:?}"),
        }
    }
    v.finish();
    v.assert_encoding(&got.encode_body().unwrap());
}

fn check_block_extents(v: &Vector, path: &str, got: &[block::BlockExtent4]) {
    assert_eq!(got.len(), v.len(path));
    for (i, e) in got.iter().enumerate() {
        let p = format!("{path}[{i}]");
        assert_eq!(e.vol_id, v.fixed::<16>(&format!("{p}.bex_vol_id")));
        assert_eq!(e.file_offset, v.u64(&format!("{p}.bex_file_offset")));
        assert_eq!(e.length, v.u64(&format!("{p}.bex_length")));
        assert_eq!(e.storage_offset, v.u64(&format!("{p}.bex_storage_offset")));
        assert_eq!(e.state.as_u32(), v.u32(&format!("{p}.bex_state")));
    }
}

#[test]
fn block_layout_update_and_hint() {
    let v = spec().generate("pnfs_block_layout4", &[("blo_extents.#", "3")]);
    let got = block::BlockLayout4::decode_body(&v.bytes).unwrap();
    check_block_extents(&v, "blo_extents", &got.extents);
    v.finish();
    v.assert_encoding(&got.encode_body().unwrap());

    let v = spec().generate("pnfs_block_layoutupdate4", &[]);
    let got = block::BlockLayoutUpdate4::decode_body(&v.bytes).unwrap();
    check_block_extents(&v, "blu_commit_list", &got.commit_list);
    v.finish();
    v.assert_encoding(&got.encode_body().unwrap());

    let v = spec().generate("pnfs_block_layouthint4", &[]);
    let got = block::BlockLayoutHint4::decode_body(&v.bytes).unwrap();
    assert_eq!(got.maximum_io_time, v.u64("blh_maximum_io_time"));
    v.finish();
    v.assert_encoding(&got.encode_body().unwrap());
}

// ---------------------------------------------------------------------------
// SCSI volumes (RFC 8154)
// ---------------------------------------------------------------------------

#[test]
fn scsi_device_address_with_every_volume_type() {
    let v = spec().generate("pnfs_scsi_deviceaddr4", &[("sda_volumes.#", "4"), ("sda_volumes[0].type", "PNFS_SCSI_VOLUME_BASE"), ("sda_volumes[1].type", "PNFS_SCSI_VOLUME_SLICE"), ("sda_volumes[2].type", "PNFS_SCSI_VOLUME_CONCAT"), ("sda_volumes[3].type", "PNFS_SCSI_VOLUME_STRIPE")]);
    let got = scsi::ScsiDeviceAddr4::decode_body(&v.bytes).unwrap();
    assert_eq!(got.volumes.len(), v.len("sda_volumes"));
    for (i, vol) in got.volumes.iter().enumerate() {
        let p = format!("sda_volumes[{i}]");
        match (v.u32(&format!("{p}.type")), vol) {
            (4, scsi::ScsiVolume4::Base { code_set, designator_type, designator, pr_key }) => {
                let s = format!("{p}.sv_simple_info");
                assert_eq!(*code_set, v.u32(&format!("{s}.sbv_code_set")));
                assert_eq!(*designator_type, v.u32(&format!("{s}.sbv_designator_type")));
                assert_eq!(designator, &v.bytes(&format!("{s}.sbv_designator")));
                assert_eq!(*pr_key, v.u64(&format!("{s}.sbv_pr_key")));
            },
            (1, scsi::ScsiVolume4::Slice { start, length, volume }) => {
                let s = format!("{p}.sv_slice_info");
                assert_eq!((*start, *length, *volume), (v.u64(&format!("{s}.ssv_start")), v.u64(&format!("{s}.ssv_length")), v.u32(&format!("{s}.ssv_volume"))));
            },
            (2, scsi::ScsiVolume4::Concat { volumes }) => assert_eq!(volumes, &v.words(&format!("{p}.sv_concat_info.scv_volumes"))),
            (3, scsi::ScsiVolume4::Stripe { stripe_unit, volumes }) => {
                let s = format!("{p}.sv_stripe_info");
                assert_eq!(*stripe_unit, v.u64(&format!("{s}.ssv_stripe_unit")));
                assert_eq!(volumes, &v.words(&format!("{s}.ssv_volumes")));
            },
            (kind, got) => panic!("volume type {kind} decoded as {got:?}"),
        }
    }
    v.finish();
    v.assert_encoding(&got.encode_body().unwrap());
}

#[test]
fn scsi_layout_and_update() {
    let v = spec().generate("pnfs_scsi_layout4", &[("sl_extents.#", "3")]);
    let got = scsi::ScsiLayout4::decode_body(&v.bytes).unwrap();
    assert_eq!(got.extents.len(), v.len("sl_extents"));
    for (i, e) in got.extents.iter().enumerate() {
        let p = format!("sl_extents[{i}]");
        assert_eq!(e.vol_id, v.fixed::<16>(&format!("{p}.se_vol_id")));
        assert_eq!(e.file_offset, v.u64(&format!("{p}.se_file_offset")));
        assert_eq!(e.length, v.u64(&format!("{p}.se_length")));
        assert_eq!(e.storage_offset, v.u64(&format!("{p}.se_storage_offset")));
        assert_eq!(e.state.as_u32(), v.u32(&format!("{p}.se_state")));
    }
    v.finish();
    v.assert_encoding(&got.encode_body().unwrap());

    let v = spec().generate("pnfs_scsi_layoutupdate4", &[]);
    let got = scsi::ScsiLayoutUpdate4::decode_body(&v.bytes).unwrap();
    assert_eq!(got.commit_list.len(), v.len("slu_commit_list"));
    for (i, r) in got.commit_list.iter().enumerate() {
        assert_eq!((r.file_offset, r.length), (v.u64(&format!("slu_commit_list[{i}].sr_file_offset")), v.u64(&format!("slu_commit_list[{i}].sr_length"))));
    }
    v.finish();
    v.assert_encoding(&got.encode_body().unwrap());
}

// ---------------------------------------------------------------------------
// OSD2 objects (RFC 5664)
// ---------------------------------------------------------------------------

fn check_objid(v: &Vector, path: &str, got: &objects::OsdObjId4) {
    assert_eq!(got.device, v.fixed::<16>(&format!("{path}.oid_device_id")));
    assert_eq!(got.partition, v.u64(&format!("{path}.oid_partition_id")));
    assert_eq!(got.object, v.u64(&format!("{path}.oid_object_id")));
}

fn check_cred(v: &Vector, path: &str, got: &objects::OsdObjectCred4) {
    check_objid(v, &format!("{path}.oc_object_id"), &got.object);
    assert_eq!(got.osd_version, v.u32(&format!("{path}.oc_osd_version")));
    assert_eq!(got.cap_key_sec, v.u32(&format!("{path}.oc_cap_key_sec")));
    assert_eq!(got.capability_key, v.bytes(&format!("{path}.oc_capability_key")));
    assert_eq!(got.capability, v.bytes(&format!("{path}.oc_capability")));
}

#[test]
fn object_layout() {
    let v = spec().generate("pnfs_osd_layout4", &[]);
    let got = objects::OsdLayout4::decode_body(&v.bytes).unwrap();
    assert_eq!(got.map.num_comps, v.u32("olo_map.odm_num_comps"));
    assert_eq!(got.map.stripe_unit, v.u64("olo_map.odm_stripe_unit"));
    assert_eq!(got.map.group_width, v.u32("olo_map.odm_group_width"));
    assert_eq!(got.map.group_depth, v.u32("olo_map.odm_group_depth"));
    assert_eq!(got.map.mirror_cnt, v.u32("olo_map.odm_mirror_cnt"));
    assert_eq!(got.map.raid_algorithm, v.u32("olo_map.odm_raid_algorithm"));
    assert_eq!(got.comps_index, v.u32("olo_comps_index"));
    assert_eq!(got.components.len(), v.len("olo_components"));
    for (i, c) in got.components.iter().enumerate() {
        check_cred(&v, &format!("olo_components[{i}]"), c);
    }
    v.finish();
    v.assert_encoding(&got.encode_body().unwrap());
}

#[test]
fn object_device_address_with_every_target_id() {
    for (kind, available) in [("OBJ_TARGET_ANON", "TRUE"), ("OBJ_TARGET_SCSI_NAME", "FALSE"), ("OBJ_TARGET_SCSI_DEVICE_ID", "TRUE")] {
        let v = spec().generate("pnfs_osd_deviceaddr4", &[("oda_targetid.oti_type", kind), ("oda_targetaddr.ota_available", available)]);
        let got = objects::OsdDeviceAddr4::decode_body(&v.bytes).unwrap();
        match (v.u32("oda_targetid.oti_type"), &got.targetid) {
            (1, objects::OsdTargetId4::Anonymous(1)) => {},
            (2, objects::OsdTargetId4::ScsiName(name)) => assert_eq!(name, &v.string("oda_targetid.oti_scsi_name")),
            (3, objects::OsdTargetId4::ScsiDeviceId(id)) => assert_eq!(id, &v.bytes("oda_targetid.oti_scsi_device_id")),
            (kind, got) => panic!("target id type {kind} decoded as {got:?}"),
        }
        let want = v.bool("oda_targetaddr.ota_available").then(|| netaddr(&v, "oda_targetaddr.ota_netaddr"));
        assert_eq!(got.targetaddr, want);
        assert_eq!(got.lun, v.fixed::<8>("oda_lun"));
        assert_eq!(got.systemid, v.bytes("oda_systemid"));
        check_cred(&v, "oda_root_obj_cred", &got.root_obj_cred);
        assert_eq!(got.osdname, v.bytes("oda_osdname"));
        v.finish();
        v.assert_encoding(&got.encode_body().unwrap());
    }
}

#[test]
fn object_layout_update_return_and_hint() {
    for valid in ["TRUE", "FALSE"] {
        let v = spec().generate("pnfs_osd_layoutupdate4", &[("olu_delta_space_used.dsu_valid", valid)]);
        let got = objects::OsdLayoutUpdate4::decode_body(&v.bytes).unwrap();
        assert_eq!(got.delta_space_used, v.bool("olu_delta_space_used.dsu_valid").then(|| v.i64("olu_delta_space_used.dsu_delta")));
        assert_eq!(got.ioerr_flag, v.bool("olu_ioerr_flag"));
        v.finish();
        v.assert_encoding(&got.encode_body().unwrap());
    }

    let v = spec().generate("pnfs_osd_layoutreturn4", &[]);
    let got = objects::OsdLayoutReturn4::decode_body(&v.bytes).unwrap();
    assert_eq!(got.ioerr_report.len(), v.len("olr_ioerr_report"));
    for (i, err) in got.ioerr_report.iter().enumerate() {
        let p = format!("olr_ioerr_report[{i}]");
        check_objid(&v, &format!("{p}.oer_component"), &err.component);
        assert_eq!(err.comp_offset, v.u64(&format!("{p}.oer_comp_offset")));
        assert_eq!(err.comp_length, v.u64(&format!("{p}.oer_comp_length")));
        assert_eq!(err.iswrite, v.bool(&format!("{p}.oer_iswrite")));
        assert_eq!(err.errno, v.u32(&format!("{p}.oer_errno")));
    }
    v.finish();
    v.assert_encoding(&got.encode_body().unwrap());

    for valid in ["TRUE", "FALSE"] {
        let v = spec().generate(
            "pnfs_osd_layouthint4",
            &[("olh_max_comps_hint.omx_valid", valid), ("olh_stripe_unit_hint.osu_valid", valid), ("olh_group_width_hint.ogw_valid", valid), ("olh_group_depth_hint.ogd_valid", valid), ("olh_mirror_cnt_hint.omc_valid", valid), ("olh_raid_algorithm_hint.ora_valid", valid)],
        );
        let got = objects::OsdLayoutHint4::decode_body(&v.bytes).unwrap();
        assert_eq!(got.max_comps, v.bool("olh_max_comps_hint.omx_valid").then(|| v.u32("olh_max_comps_hint.omx_max_comps")));
        assert_eq!(got.stripe_unit, v.bool("olh_stripe_unit_hint.osu_valid").then(|| v.u64("olh_stripe_unit_hint.osu_stripe_unit")));
        assert_eq!(got.group_width, v.bool("olh_group_width_hint.ogw_valid").then(|| v.u32("olh_group_width_hint.ogw_group_width")));
        assert_eq!(got.group_depth, v.bool("olh_group_depth_hint.ogd_valid").then(|| v.u32("olh_group_depth_hint.ogd_group_depth")));
        assert_eq!(got.mirror_cnt, v.bool("olh_mirror_cnt_hint.omc_valid").then(|| v.u32("olh_mirror_cnt_hint.omc_mirror_cnt")));
        assert_eq!(got.raid_algorithm, v.bool("olh_raid_algorithm_hint.ora_valid").then(|| v.u32("olh_raid_algorithm_hint.ora_raid_algorithm")));
        v.finish();
        v.assert_encoding(&got.encode_body().unwrap());
    }
}
