//! Every operation's result, encoded from the RFC XDR and decoded by the
//! crate.
//!
//! Each test asks the oracle for a valid `nfs_resop4`, wraps it in a
//! COMPOUND reply, decodes it with the crate, and compares every decoded
//! field with the generated value at its RFC field path. The decoder must
//! consume the reply exactly, and `finish()` fails if the test left any
//! generated field unchecked.

use nfs_v4::res::{CompoundRes, ResOp, ResOpData};
use nfs_v4::wire::{ChangeInfo4, LockType4, Netaddr4, NfsAce4, NfsFtype4, NfsTime4, OpenDelegation4, ReadDelegation4, SpaceLimit4, StableHow4, Stateid4, WhyNoDelegation4, WriteDelegation4};
use nfs_v4::wire_v41::{ChannelAttrs4, ChannelDirFromServer4, GetDirDelegation4, LayoutIoMode4, LayoutType4, StateProtect4R, StateProtectOps4};
use nfs_v4::wire_v42::{Netloc4, ReadPlusContent, WriteResponse4};
use onc_xdr::Unpack;

use crate::oracle::{Vector, spec};

/// A generated `nfs_resop4` for `op`, and the crate's decoding of a COMPOUND
/// reply that holds it.
fn res(op: &str, choices: &[(&str, &str)]) -> (Vector, ResOp) {
    let mut all = vec![("resop", op)];
    all.extend_from_slice(choices);
    let v = spec().generate("nfs_resop4", &all);

    // COMPOUND4res: status, an empty tag, one result.
    let status = u32::from_be_bytes(v.bytes[4..8].try_into().unwrap());
    let mut wire = status.to_be_bytes().to_vec();
    wire.extend_from_slice(&0u32.to_be_bytes());
    wire.extend_from_slice(&1u32.to_be_bytes());
    wire.extend_from_slice(&v.bytes);

    let (compound, consumed) = CompoundRes::unpack(&mut &wire[..]).unwrap_or_else(|e| panic!("{op}: {e}"));
    assert_eq!(consumed, wire.len(), "{op}: the decoder left {} bytes of the reply unread", wire.len() - consumed);
    assert_eq!(compound.status, status);
    assert_eq!(compound.results.len(), 1, "{op}");
    let r = compound.results.into_iter().next().unwrap();
    assert_eq!(r.op_code, v.u32("resop"), "{op}");
    (v, r)
}

fn sid(v: &Vector, path: &str) -> Stateid4 {
    Stateid4 { seqid: v.u32(&format!("{path}.seqid")), other: v.fixed(&format!("{path}.other")) }
}

fn time(v: &Vector, path: &str) -> NfsTime4 {
    NfsTime4 { seconds: v.i64(&format!("{path}.seconds")), nseconds: v.u32(&format!("{path}.nseconds")) }
}

fn cinfo(v: &Vector, path: &str) -> ChangeInfo4 {
    ChangeInfo4 { atomic: v.bool(&format!("{path}.atomic")), before: v.u64(&format!("{path}.before")), after: v.u64(&format!("{path}.after")) }
}

fn ace(v: &Vector, path: &str) -> NfsAce4 {
    NfsAce4 { ace_type: v.u32(&format!("{path}.type")), flag: v.u32(&format!("{path}.flag")), access_mask: v.u32(&format!("{path}.access_mask")), who: v.string(&format!("{path}.who")) }
}

fn netaddr(v: &Vector, path: &str) -> Netaddr4 {
    Netaddr4 { netid: v.string(&format!("{path}.na_r_netid")), addr: v.string(&format!("{path}.na_r_addr")) }
}

fn channel(v: &Vector, path: &str) -> ChannelAttrs4 {
    ChannelAttrs4 {
        headerpadsize: v.u32(&format!("{path}.ca_headerpadsize")),
        maxrequestsize: v.u32(&format!("{path}.ca_maxrequestsize")),
        maxresponsesize: v.u32(&format!("{path}.ca_maxresponsesize")),
        maxresponsesize_cached: v.u32(&format!("{path}.ca_maxresponsesize_cached")),
        maxoperations: v.u32(&format!("{path}.ca_maxoperations")),
        maxrequests: v.u32(&format!("{path}.ca_maxrequests")),
        rdma_ird: v.words(&format!("{path}.ca_rdma_ird")).first().copied(),
    }
}

fn write_response(v: &Vector, path: &str) -> WriteResponse4 {
    let callback_id = (v.len(&format!("{path}.wr_callback_id")) == 1).then(|| sid(v, &format!("{path}.wr_callback_id[0]")));
    WriteResponse4 { callback_id, count: v.u64(&format!("{path}.wr_count")), committed: StableHow4::from_u32(v.u32(&format!("{path}.wr_committed"))), writeverf: v.fixed(&format!("{path}.wr_writeverf")) }
}

/// The `open_delegation4` at `path`, as the RFC fields say it should decode.
fn delegation(v: &Vector, path: &str) -> OpenDelegation4 {
    let read = |v: &Vector| ReadDelegation4 { stateid: sid(v, &format!("{path}.read.stateid")), recall: v.bool(&format!("{path}.read.recall")), permissions: ace(v, &format!("{path}.read.permissions")) };
    let write = |v: &Vector| {
        let l = format!("{path}.write.space_limit");
        let space_limit = match v.u32(&format!("{l}.limitby")) {
            1 => SpaceLimit4::Size(v.u64(&format!("{l}.filesize"))),
            2 => SpaceLimit4::Blocks { num_blocks: v.u32(&format!("{l}.mod_blocks.num_blocks")), bytes_per_block: v.u32(&format!("{l}.mod_blocks.bytes_per_block")) },
            other => panic!("limit_by4 {other}"),
        };
        WriteDelegation4 { stateid: sid(v, &format!("{path}.write.stateid")), recall: v.bool(&format!("{path}.write.recall")), space_limit, permissions: ace(v, &format!("{path}.write.permissions")) }
    };
    match v.u32(&format!("{path}.delegation_type")) {
        0 => OpenDelegation4::None,
        1 => OpenDelegation4::Read(read(v)),
        2 => OpenDelegation4::Write(write(v)),
        3 => {
            let why = WhyNoDelegation4::from_u32(v.u32(&format!("{path}.od_whynone.ond_why")));
            let will_notify = match why {
                WhyNoDelegation4::Contention => v.bool(&format!("{path}.od_whynone.ond_server_will_push_deleg")),
                WhyNoDelegation4::Resource => v.bool(&format!("{path}.od_whynone.ond_server_will_signal_avail")),
                _ => false,
            };
            OpenDelegation4::NoneExt { why, will_notify }
        },
        4 => OpenDelegation4::ReadAttrsDeleg(read(v)),
        5 => OpenDelegation4::WriteAttrsDeleg(write(v)),
        other => panic!("open_delegation_type4 {other}"),
    }
}

/// Every arm of `open_delegation4`, as choices relative to the union's path.
const DELEGATION_ARMS: [&[(&str, &str)]; 11] = [
    &[("delegation_type", "OPEN_DELEGATE_NONE")],
    &[("delegation_type", "OPEN_DELEGATE_READ")],
    &[("delegation_type", "OPEN_DELEGATE_WRITE"), ("write.space_limit.limitby", "NFS_LIMIT_SIZE")],
    &[("delegation_type", "OPEN_DELEGATE_WRITE"), ("write.space_limit.limitby", "NFS_LIMIT_BLOCKS")],
    &[("delegation_type", "OPEN_DELEGATE_NONE_EXT"), ("od_whynone.ond_why", "WND4_NOT_WANTED")],
    &[("delegation_type", "OPEN_DELEGATE_NONE_EXT"), ("od_whynone.ond_why", "WND4_CONTENTION"), ("od_whynone.ond_server_will_push_deleg", "=1")],
    &[("delegation_type", "OPEN_DELEGATE_NONE_EXT"), ("od_whynone.ond_why", "WND4_RESOURCE"), ("od_whynone.ond_server_will_signal_avail", "=1")],
    &[("delegation_type", "OPEN_DELEGATE_NONE_EXT"), ("od_whynone.ond_why", "WND4_IS_DIR")],
    &[("delegation_type", "OPEN_DELEGATE_READ_ATTRS_DELEG")],
    &[("delegation_type", "OPEN_DELEGATE_WRITE_ATTRS_DELEG"), ("write.space_limit.limitby", "NFS_LIMIT_SIZE")],
    &[("delegation_type", "OPEN_DELEGATE_WRITE_ATTRS_DELEG"), ("write.space_limit.limitby", "NFS_LIMIT_BLOCKS")],
];

fn prefixed(prefix: &str, arm: &[(&str, &'static str)]) -> Vec<(String, &'static str)> {
    arm.iter().map(|(k, val)| (format!("{prefix}.{k}"), *val)).collect()
}

// ---------------------------------------------------------------------------
// Operations whose result is a status alone
// ---------------------------------------------------------------------------

/// (operation, union arm, status field)
const STATUS_ONLY: [(&str, &str, &str); 27] = [
    ("OP_DELEGPURGE", "opdelegpurge", "status"),
    ("OP_DELEGRETURN", "opdelegreturn", "status"),
    ("OP_LOOKUP", "oplookup", "status"),
    ("OP_LOOKUPP", "oplookupp", "status"),
    ("OP_NVERIFY", "opnverify", "status"),
    ("OP_OPENATTR", "opopenattr", "status"),
    ("OP_PUTFH", "opputfh", "status"),
    ("OP_PUTPUBFH", "opputpubfh", "status"),
    ("OP_PUTROOTFH", "opputrootfh", "status"),
    ("OP_RENEW", "oprenew", "status"),
    ("OP_RESTOREFH", "oprestorefh", "status"),
    ("OP_SAVEFH", "opsavefh", "status"),
    ("OP_SETCLIENTID_CONFIRM", "opsetclientid_confirm", "status"),
    ("OP_VERIFY", "opverify", "status"),
    ("OP_RELEASE_LOCKOWNER", "oprelease_lockowner", "status"),
    ("OP_BACKCHANNEL_CTL", "opbackchannel_ctl", "bcr_status"),
    ("OP_DESTROY_SESSION", "opdestroy_session", "dsr_status"),
    ("OP_FREE_STATEID", "opfree_stateid", "fsr_status"),
    ("OP_DESTROY_CLIENTID", "opdestroy_clientid", "dcr_status"),
    ("OP_RECLAIM_COMPLETE", "opreclaim_complete", "rcr_status"),
    ("OP_ALLOCATE", "opallocate", "ar_status"),
    ("OP_DEALLOCATE", "opdeallocate", "dr_status"),
    ("OP_LAYOUTERROR", "oplayouterror", "ler_status"),
    ("OP_LAYOUTSTATS", "oplayoutstats", "lsr_status"),
    ("OP_OFFLOAD_CANCEL", "opoffload_cancel", "ocr_status"),
    ("OP_CLONE", "opclone", "cl_status"),
    ("OP_LAYOUT_WCC", "oplayout_wcc", "lowr_status"),
];

#[test]
fn status_only_operations() {
    for (op, arm, field) in STATUS_ONLY {
        let path = format!("{arm}.{field}");
        for status in ["NFS4_OK", "NFS4ERR_ACCESS", "NFS4ERR_DELAY"] {
            let (v, r) = res(op, &[(&path, status)]);
            assert_eq!(r.status, v.u32(&path), "{op}");
            assert!(matches!(r.data, ResOpData::None), "{op}: {:?}", r.data);
            v.finish();
        }
    }
    let (v, r) = res("OP_ILLEGAL", &[("opillegal.status", "NFS4ERR_OP_ILLEGAL")]);
    assert_eq!(r.status, v.u32("opillegal.status"));
    v.finish();
}

/// (operation, union arm, status field) for every operation with a body on
/// success. A failure of any of them carries nothing unless a test below
/// says otherwise.
const WITH_BODY: [(&str, &str, &str); 47] = [
    ("OP_ACCESS", "opaccess", "status"),
    ("OP_CLOSE", "opclose", "status"),
    ("OP_COMMIT", "opcommit", "status"),
    ("OP_CREATE", "opcreate", "status"),
    ("OP_GETATTR", "opgetattr", "status"),
    ("OP_GETFH", "opgetfh", "status"),
    ("OP_LINK", "oplink", "status"),
    ("OP_LOCK", "oplock", "status"),
    ("OP_LOCKT", "oplockt", "status"),
    ("OP_LOCKU", "oplocku", "status"),
    ("OP_OPEN", "opopen", "status"),
    ("OP_OPEN_CONFIRM", "opopen_confirm", "status"),
    ("OP_OPEN_DOWNGRADE", "opopen_downgrade", "status"),
    ("OP_READ", "opread", "status"),
    ("OP_READDIR", "opreaddir", "status"),
    ("OP_READLINK", "opreadlink", "status"),
    ("OP_REMOVE", "opremove", "status"),
    ("OP_RENAME", "oprename", "status"),
    ("OP_SECINFO", "opsecinfo", "status"),
    ("OP_SETCLIENTID", "opsetclientid", "status"),
    ("OP_WRITE", "opwrite", "status"),
    ("OP_BIND_CONN_TO_SESSION", "opbind_conn_to_session", "bctsr_status"),
    ("OP_EXCHANGE_ID", "opexchange_id", "eir_status"),
    ("OP_CREATE_SESSION", "opcreate_session", "csr_status"),
    ("OP_GET_DIR_DELEGATION", "opget_dir_delegation", "gddr_status"),
    ("OP_GETDEVICEINFO", "opgetdeviceinfo", "gdir_status"),
    ("OP_GETDEVICELIST", "opgetdevicelist", "gdlr_status"),
    ("OP_LAYOUTCOMMIT", "oplayoutcommit", "locr_status"),
    ("OP_LAYOUTGET", "oplayoutget", "logr_status"),
    ("OP_LAYOUTRETURN", "oplayoutreturn", "lorr_status"),
    ("OP_SECINFO_NO_NAME", "opsecinfo_no_name", "status"),
    ("OP_SEQUENCE", "opsequence", "sr_status"),
    ("OP_SET_SSV", "opset_ssv", "ssr_status"),
    ("OP_TEST_STATEID", "optest_stateid", "tsr_status"),
    ("OP_WANT_DELEGATION", "opwant_delegation", "wdr_status"),
    ("OP_COPY", "opcopy", "cr_status"),
    ("OP_COPY_NOTIFY", "opcopy_notify", "cnr_status"),
    ("OP_IO_ADVISE", "opio_advise", "ior_status"),
    ("OP_OFFLOAD_STATUS", "opoffload_status", "osr_status"),
    ("OP_READ_PLUS", "opread_plus", "rp_status"),
    ("OP_SEEK", "opseek", "sa_status"),
    ("OP_WRITE_SAME", "opwrite_same", "wsr_status"),
    ("OP_GETXATTR", "opgetxattr", "gxr_status"),
    ("OP_SETXATTR", "opsetxattr", "sxr_status"),
    ("OP_LISTXATTRS", "oplistxattrs", "lxr_status"),
    ("OP_REMOVEXATTR", "opremovexattr", "rxr_status"),
    ("OP_SETATTR", "opsetattr", "status"),
];

/// A failure with an ordinary status carries no body, and the decoder reads
/// exactly the status. (SETATTR is the exception: its bitmap follows any
/// status, and it has its own test.)
#[test]
fn an_ordinary_failure_of_any_operation_carries_nothing() {
    for (op, arm, field) in WITH_BODY {
        if op == "OP_SETATTR" {
            continue;
        }
        let path = format!("{arm}.{field}");
        let (v, r) = res(op, &[(&path, "NFS4ERR_SERVERFAULT")]);
        assert_eq!(r.status, 10006, "{op}");
        assert_eq!(r.status, v.u32(&path));
        assert!(matches!(r.data, ResOpData::None), "{op}: {:?}", r.data);
        v.finish();
    }
}

/// The two tables above and the special cases name every operation the RFCs
/// define.
#[test]
fn every_operation_of_the_rfc_union_is_covered() {
    let mut covered: Vec<&str> = STATUS_ONLY.iter().map(|t| t.0).chain(WITH_BODY.iter().map(|t| t.0)).collect();
    covered.push("OP_ILLEGAL");
    let mut missing = Vec::new();
    for op in spec().union_labels("nfs_resop4") {
        let name = spec().enum_name("nfs_opnum4", op).unwrap();
        if !covered.contains(&name.as_str()) {
            missing.push(name);
        }
    }
    assert!(missing.is_empty(), "operations with no result test: {missing:?}");
    // And each one with a body is named by a test, beyond its row in the
    // table above.
    let source = include_str!("conformance_res.rs");
    for (op, _, _) in WITH_BODY {
        assert!(source.matches(&format!("\"{op}\"")).count() >= 2, "{op} has no success test");
    }
}

// ---------------------------------------------------------------------------
// NFSv4.0
// ---------------------------------------------------------------------------

#[test]
fn access() {
    let (v, r) = res("OP_ACCESS", &[("opaccess.status", "NFS4_OK")]);
    assert_eq!(r.status, v.u32("opaccess.status"));
    let ResOpData::Access { supported, access } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(supported, v.u32("opaccess.resok4.supported"));
    assert_eq!(access, v.u32("opaccess.resok4.access"));
    v.finish();
}

#[test]
fn stateid_results() {
    for (op, status, stateid) in [
        ("OP_CLOSE", "opclose.status", "opclose.open_stateid"),
        ("OP_LOCK", "oplock.status", "oplock.resok4.lock_stateid"),
        ("OP_LOCKU", "oplocku.status", "oplocku.lock_stateid"),
        ("OP_OPEN_CONFIRM", "opopen_confirm.status", "opopen_confirm.resok4.open_stateid"),
        ("OP_OPEN_DOWNGRADE", "opopen_downgrade.status", "opopen_downgrade.resok4.open_stateid"),
    ] {
        let (v, r) = res(op, &[(status, "NFS4_OK")]);
        assert_eq!(r.status, v.u32(status));
        let ResOpData::Stateid(got) = r.data else { panic!("{op}: {:?}", r.data) };
        assert_eq!(got, sid(&v, stateid), "{op}");
        v.finish();
    }
}

#[test]
fn commit() {
    let (v, r) = res("OP_COMMIT", &[("opcommit.status", "NFS4_OK")]);
    assert_eq!(r.status, v.u32("opcommit.status"));
    let ResOpData::CommitVerf(verf) = r.data else { panic!("{:?}", r.data) };
    assert_eq!(verf, v.fixed::<8>("opcommit.resok4.writeverf"));
    v.finish();
}

#[test]
fn create() {
    let (v, r) = res("OP_CREATE", &[("opcreate.status", "NFS4_OK")]);
    assert_eq!(r.status, v.u32("opcreate.status"));
    let ResOpData::Create { cinfo: got, attrset } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(got, cinfo(&v, "opcreate.resok4.cinfo"));
    assert_eq!(attrset, v.words("opcreate.resok4.attrset"));
    v.finish();
}

/// type (1) = NF4DIR, fileid (20) = 0x0102030405060708.
const TWO_ATTRS: [(&str, &str); 3] = [("attrmask.#", "1"), ("attrmask[0]", "=0x100002"), ("attr_vals", "hex:000000020102030405060708")];

#[test]
fn getattr() {
    let owned = prefixed("opgetattr.resok4.obj_attributes", &TWO_ATTRS);
    let mut choices: Vec<(&str, &str)> = owned.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    choices.push(("opgetattr.status", "NFS4_OK"));
    let (v, r) = res("OP_GETATTR", &choices);
    assert_eq!(r.status, v.u32("opgetattr.status"));
    let ResOpData::Getattr(attrs) = r.data else { panic!("{:?}", r.data) };
    assert_eq!(attrs.ftype, Some(NfsFtype4::Dir));
    assert_eq!(attrs.fileid, Some(0x0102_0304_0506_0708));
    assert_eq!(attrs.undecoded_from, None);
    assert_eq!(v.words("opgetattr.resok4.obj_attributes.attrmask"), [0x10_0002]);
    assert_eq!(v.bytes("opgetattr.resok4.obj_attributes.attr_vals").len(), 12);
    v.finish();
}

#[test]
fn getfh() {
    let (v, r) = res("OP_GETFH", &[("opgetfh.status", "NFS4_OK")]);
    assert_eq!(r.status, v.u32("opgetfh.status"));
    let ResOpData::Fh(fh) = r.data else { panic!("{:?}", r.data) };
    assert_eq!(fh, v.bytes("opgetfh.resok4.object"));
    v.finish();
}

#[test]
fn change_info_results() {
    for (op, status, at) in [("OP_LINK", "oplink.status", "oplink.resok4.cinfo"), ("OP_REMOVE", "opremove.status", "opremove.resok4.cinfo"), ("OP_SETXATTR", "opsetxattr.sxr_status", "opsetxattr.sxr_info"), ("OP_REMOVEXATTR", "opremovexattr.rxr_status", "opremovexattr.rxr_info")] {
        let (v, r) = res(op, &[(status, "NFS4_OK")]);
        assert_eq!(r.status, v.u32(status));
        let ResOpData::ChangeInfo(got) = r.data else { panic!("{op}: {:?}", r.data) };
        assert_eq!(got, cinfo(&v, at), "{op}");
        v.finish();
    }
}

#[test]
fn a_denied_lock_names_the_lock_in_the_way() {
    for (op, arm) in [("OP_LOCK", "oplock"), ("OP_LOCKT", "oplockt")] {
        let (v, r) = res(op, &[(&format!("{arm}.status"), "NFS4ERR_DENIED")]);
        assert_eq!(r.status, v.u32(&format!("{arm}.status")));
        let ResOpData::LockDenied(denied) = r.data else { panic!("{op}: {:?}", r.data) };
        let d = format!("{arm}.denied");
        assert_eq!(denied.offset, v.u64(&format!("{d}.offset")));
        assert_eq!(denied.length, v.u64(&format!("{d}.length")));
        assert_eq!(denied.locktype, LockType4::from_u32(v.u32(&format!("{d}.locktype"))));
        assert_eq!(denied.owner.clientid, v.u64(&format!("{d}.owner.clientid")));
        assert_eq!(denied.owner.owner, v.bytes(&format!("{d}.owner.owner")));
        v.finish();
    }
    // LOCKT succeeding means no conflict: nothing follows the status.
    let (v, r) = res("OP_LOCKT", &[("oplockt.status", "NFS4_OK")]);
    assert_eq!(r.status, v.u32("oplockt.status"));
    assert!(matches!(r.data, ResOpData::None));
    v.finish();
}

#[test]
fn open_with_every_delegation_outcome() {
    for arm in DELEGATION_ARMS {
        let owned = prefixed("opopen.resok4.delegation", arm);
        let mut choices: Vec<(&str, &str)> = owned.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        choices.push(("opopen.status", "NFS4_OK"));
        let (v, r) = res("OP_OPEN", &choices);
        assert_eq!(r.status, v.u32("opopen.status"));
        let ResOpData::Open { stateid, cinfo: got, rflags, attrset, delegation: deleg } = r.data else { panic!("{:?}", r.data) };
        assert_eq!(stateid, sid(&v, "opopen.resok4.stateid"));
        assert_eq!(got, cinfo(&v, "opopen.resok4.cinfo"));
        assert_eq!(rflags, v.u32("opopen.resok4.rflags"));
        assert_eq!(attrset, v.words("opopen.resok4.attrset"));
        assert_eq!(deleg, delegation(&v, "opopen.resok4.delegation"), "{arm:?}");
        v.finish();
    }
}

#[test]
fn read() {
    let (v, r) = res("OP_READ", &[("opread.status", "NFS4_OK"), ("opread.resok4.data", "str:hello")]);
    assert_eq!(r.status, v.u32("opread.status"));
    let ResOpData::Read { eof, data } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(eof, v.bool("opread.resok4.eof"));
    assert_eq!(data, v.bytes("opread.resok4.data"));
    v.finish();
}

#[test]
fn readdir() {
    // The first entry carries attributes; the second carries none.
    let owned = prefixed("opreaddir.resok4.reply.entries.attrs", &TWO_ATTRS);
    let mut choices: Vec<(&str, &str)> = owned.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    choices.push(("opreaddir.status", "NFS4_OK"));
    let (v, r) = res("OP_READDIR", &choices);
    assert_eq!(r.status, v.u32("opreaddir.status"));
    let ResOpData::Readdir { cookieverf, entries, eof } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(cookieverf, v.fixed::<8>("opreaddir.resok4.cookieverf"));
    assert_eq!(eof, v.bool("opreaddir.resok4.reply.eof"));

    let mut path = "opreaddir.resok4.reply.entries".to_owned();
    let mut seen = 0;
    while v.present(&path) {
        let entry = &entries[seen];
        assert_eq!(entry.cookie, v.u64(&format!("{path}.cookie")));
        assert_eq!(entry.name, v.bytes(&format!("{path}.name")));
        let mask = v.words(&format!("{path}.attrs.attrmask"));
        let vals = v.bytes(&format!("{path}.attrs.attr_vals"));
        match &entry.attrs {
            Some(attrs) => {
                assert_eq!(mask, [0x10_0002]);
                assert_eq!(vals.len(), 12);
                assert_eq!(attrs.ftype, Some(NfsFtype4::Dir));
                assert_eq!(attrs.fileid, Some(0x0102_0304_0506_0708));
            },
            None => assert!(mask.is_empty() && vals.is_empty()),
        }
        path.push_str(".nextentry");
        seen += 1;
    }
    assert_eq!(seen, 2);
    assert_eq!(entries.len(), 2);
    assert!(entries[0].attrs.is_some() && entries[1].attrs.is_none());
    v.finish();

    // An empty directory.
    let (v, r) = res("OP_READDIR", &[("opreaddir.status", "NFS4_OK"), ("opreaddir.resok4.reply.entries.?", "0")]);
    assert_eq!(r.status, v.u32("opreaddir.status"));
    let ResOpData::Readdir { cookieverf, entries, eof } = r.data else { panic!("{:?}", r.data) };
    assert!(entries.is_empty() && !v.present("opreaddir.resok4.reply.entries"));
    assert_eq!(cookieverf, v.fixed::<8>("opreaddir.resok4.cookieverf"));
    assert_eq!(eof, v.bool("opreaddir.resok4.reply.eof"));
    v.finish();
}

/// A name no UTF-8 string spells: `caf`, Latin-1 e-acute, and 0xFF, which
/// UTF-8 never uses.
const NOT_UTF8: &[u8] = b"caf\xe9\xff";
/// [`NOT_UTF8`] as an oracle choice.
const NOT_UTF8_HEX: &str = "hex:636166e9ff";

/// A server that keeps names as uninterpreted bytes lists them as they are
/// (RFC 7530 sec. 12.3, sec. 12.8), and the bytes are what names the entry
/// in a later LOOKUP: a READDIR entry whose name is not UTF-8 decodes to
/// exactly those bytes, with no replacement character in their place.
#[test]
fn readdir_keeps_a_name_that_is_not_utf8() {
    let entries_at = "opreaddir.resok4.reply.entries";
    let (v, r) = res("OP_READDIR", &[("opreaddir.status", "NFS4_OK"), (&format!("{entries_at}.name"), NOT_UTF8_HEX), (&format!("{entries_at}.nextentry.name"), "str:plain"), (&format!("{entries_at}.nextentry.nextentry.?"), "0")]);
    assert_eq!(r.status, v.u32("opreaddir.status"));
    let ResOpData::Readdir { cookieverf, entries, eof } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(cookieverf, v.fixed::<8>("opreaddir.resok4.cookieverf"));
    assert_eq!(eof, v.bool("opreaddir.resok4.reply.eof"));
    assert_eq!(entries.len(), 2);
    assert!(v.present(entries_at) && v.present(&format!("{entries_at}.nextentry")));

    assert_eq!(v.bytes(&format!("{entries_at}.name")), NOT_UTF8);
    assert_eq!(entries[0].name, NOT_UTF8);
    assert!(std::str::from_utf8(&entries[0].name).is_err());
    assert_eq!(entries[0].cookie, v.u64(&format!("{entries_at}.cookie")));
    assert_eq!(v.bytes(&format!("{entries_at}.nextentry.name")), b"plain");
    assert_eq!(entries[1].name, b"plain");
    assert_eq!(entries[1].cookie, v.u64(&format!("{entries_at}.nextentry.cookie")));
    assert!(!v.present(&format!("{entries_at}.nextentry.nextentry")));
    // The attributes are not what this test is about.
    v.skip(&format!("{entries_at}.attrs"));
    v.skip(&format!("{entries_at}.nextentry.attrs"));
    v.finish();
}

#[test]
fn readlink() {
    let (v, r) = res("OP_READLINK", &[("opreadlink.status", "NFS4_OK"), ("opreadlink.resok4.link", "str:../target")]);
    assert_eq!(r.status, v.u32("opreadlink.status"));
    let ResOpData::Readlink(link) = r.data else { panic!("{:?}", r.data) };
    assert_eq!(link, v.bytes("opreadlink.resok4.link"));
    v.finish();

    // A link's contents are opaque and need not be UTF-8 (RFC 7530
    // sec. 12.4): `/tmp/` and two bytes that are not.
    let (v, r) = res("OP_READLINK", &[("opreadlink.status", "NFS4_OK"), ("opreadlink.resok4.link", "hex:2f746d702fe9ff")]);
    assert_eq!(r.status, v.u32("opreadlink.status"));
    let ResOpData::Readlink(link) = r.data else { panic!("{:?}", r.data) };
    assert_eq!(v.bytes("opreadlink.resok4.link"), b"/tmp/\xe9\xff");
    assert_eq!(link, b"/tmp/\xe9\xff");
    v.finish();
}

#[test]
fn rename() {
    let (v, r) = res("OP_RENAME", &[("oprename.status", "NFS4_OK")]);
    assert_eq!(r.status, v.u32("oprename.status"));
    let ResOpData::RenameInfo { source, target } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(source, cinfo(&v, "oprename.resok4.source_cinfo"));
    assert_eq!(target, cinfo(&v, "oprename.resok4.target_cinfo"));
    v.finish();
}

#[test]
fn secinfo_with_and_without_a_gss_triple() {
    for (op, arm) in [("OP_SECINFO", "opsecinfo"), ("OP_SECINFO_NO_NAME", "opsecinfo_no_name")] {
        let a = format!("{arm}.resok4");
        let choices = [(format!("{arm}.status"), "NFS4_OK"), (format!("{a}.#"), "3"), (format!("{a}[0].flavor"), "RPCSEC_GSS"), (format!("{a}[1].flavor"), "AUTH_SYS"), (format!("{a}[2].flavor"), "AUTH_NONE")];
        let choices: Vec<(&str, &str)> = choices.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        let (v, r) = res(op, &choices);
        assert_eq!(r.status, v.u32(&format!("{arm}.status")));
        let ResOpData::SecFlavors(flavors) = r.data else { panic!("{op}: {:?}", r.data) };
        assert_eq!(flavors.len(), v.len(&a));
        for (i, got) in flavors.iter().enumerate() {
            assert_eq!(got.flavor, v.u32(&format!("{a}[{i}].flavor")));
            if got.flavor == 6 {
                let info = format!("{a}[{i}].flavor_info");
                assert_eq!(got.gss_oid, Some(v.bytes(&format!("{info}.oid"))));
                assert_eq!(got.gss_qop, Some(v.u32(&format!("{info}.qop"))));
                assert_eq!(got.gss_service, Some(v.u32(&format!("{info}.service"))));
            } else {
                assert!(got.gss_oid.is_none() && got.gss_qop.is_none() && got.gss_service.is_none());
            }
        }
        v.finish();
    }
}

/// SETATTR's result is a struct: the bitmap follows the status whatever the
/// status is.
#[test]
fn setattr_returns_its_bitmap_on_success_and_on_failure() {
    for status in ["NFS4_OK", "NFS4ERR_ACCESS", "NFS4ERR_PERM", "NFS4ERR_ATTRNOTSUPP"] {
        let (v, r) = res("OP_SETATTR", &[("opsetattr.status", status)]);
        assert_eq!(r.status, v.u32("opsetattr.status"));
        let ResOpData::Bitmap(words) = r.data else { panic!("{status}: {:?}", r.data) };
        assert_eq!(words, v.words("opsetattr.attrsset"), "{status}");
        v.finish();
    }
}

#[test]
fn setclientid_and_the_client_id_in_use_reply() {
    let (v, r) = res("OP_SETCLIENTID", &[("opsetclientid.status", "NFS4_OK")]);
    assert_eq!(r.status, v.u32("opsetclientid.status"));
    let ResOpData::Setclientid { clientid, confirm_verifier } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(clientid, v.u64("opsetclientid.resok4.clientid"));
    assert_eq!(confirm_verifier, v.fixed::<8>("opsetclientid.resok4.setclientid_confirm"));
    v.finish();

    let (v, r) = res("OP_SETCLIENTID", &[("opsetclientid.status", "NFS4ERR_CLID_INUSE")]);
    assert_eq!(r.status, v.u32("opsetclientid.status"));
    let ResOpData::ClientIdInUse(addr) = r.data else { panic!("{:?}", r.data) };
    assert_eq!(addr, netaddr(&v, "opsetclientid.client_using"));
    v.finish();
}

#[test]
fn write() {
    let (v, r) = res("OP_WRITE", &[("opwrite.status", "NFS4_OK")]);
    assert_eq!(r.status, v.u32("opwrite.status"));
    let ResOpData::WriteRes { count, committed, writeverf } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(count, v.u32("opwrite.resok4.count"));
    assert_eq!(committed, StableHow4::from_u32(v.u32("opwrite.resok4.committed")));
    assert_eq!(writeverf, v.fixed::<8>("opwrite.resok4.writeverf"));
    v.finish();
}

// ---------------------------------------------------------------------------
// NFSv4.1
// ---------------------------------------------------------------------------

#[test]
fn bind_conn_to_session() {
    for dir in ["CDFS4_FORE", "CDFS4_BACK", "CDFS4_BOTH"] {
        let p = "opbind_conn_to_session";
        let (v, r) = res("OP_BIND_CONN_TO_SESSION", &[(&format!("{p}.bctsr_status"), "NFS4_OK"), (&format!("{p}.bctsr_resok4.bctsr_dir"), dir)]);
        assert_eq!(r.status, v.u32(&format!("{p}.bctsr_status")));
        let ResOpData::BindConnToSession { sessionid, dir: got, use_rdma } = r.data else { panic!("{:?}", r.data) };
        assert_eq!(sessionid, v.fixed::<16>(&format!("{p}.bctsr_resok4.bctsr_sessid")));
        assert_eq!(got, ChannelDirFromServer4::from_u32(v.u32(&format!("{p}.bctsr_resok4.bctsr_dir"))));
        assert_eq!(use_rdma, v.bool(&format!("{p}.bctsr_resok4.bctsr_use_conn_in_rdma_mode")));
        v.finish();
    }
}

fn protect_ops(v: &Vector, path: &str) -> StateProtectOps4 {
    StateProtectOps4 { must_enforce: v.words(&format!("{path}.spo_must_enforce")), must_allow: v.words(&format!("{path}.spo_must_allow")) }
}

#[test]
fn exchange_id_with_every_state_protection() {
    for (how, impl_count) in [("SP4_NONE", "1"), ("SP4_MACH_CRED", "0"), ("SP4_SSV", "1")] {
        let p = "opexchange_id.eir_resok4";
        let (v, r) = res("OP_EXCHANGE_ID", &[("opexchange_id.eir_status", "NFS4_OK"), (&format!("{p}.eir_state_protect.spr_how"), how), (&format!("{p}.eir_server_impl_id.#"), impl_count)]);
        assert_eq!(r.status, v.u32("opexchange_id.eir_status"));
        let ResOpData::ExchangeId { clientid, sequenceid, flags, state_protect, server_owner, server_scope, impl_id } = r.data else { panic!("{:?}", r.data) };
        assert_eq!(clientid, v.u64(&format!("{p}.eir_clientid")));
        assert_eq!(sequenceid, v.u32(&format!("{p}.eir_sequenceid")));
        assert_eq!(flags, v.u32(&format!("{p}.eir_flags")));
        let sp = format!("{p}.eir_state_protect");
        match (v.u32(&format!("{sp}.spr_how")), state_protect) {
            (0, StateProtect4R::None) => {},
            (1, StateProtect4R::MachCred(ops)) => assert_eq!(ops, protect_ops(&v, &format!("{sp}.spr_mach_ops"))),
            (2, StateProtect4R::Ssv(info)) => {
                let s = format!("{sp}.spr_ssv_info");
                assert_eq!(info.ops, protect_ops(&v, &format!("{s}.spi_ops")));
                assert_eq!(info.hash_alg, v.u32(&format!("{s}.spi_hash_alg")));
                assert_eq!(info.encr_alg, v.u32(&format!("{s}.spi_encr_alg")));
                assert_eq!(info.ssv_len, v.u32(&format!("{s}.spi_ssv_len")));
                assert_eq!(info.window, v.u32(&format!("{s}.spi_window")));
                let handles: Vec<Vec<u8>> = (0..v.len(&format!("{s}.spi_handles"))).map(|i| v.bytes(&format!("{s}.spi_handles[{i}]"))).collect();
                assert_eq!(info.handles, handles);
            },
            (how, got) => panic!("state_protect_how4 {how} decoded as {got:?}"),
        }
        assert_eq!(server_owner.minor_id, v.u64(&format!("{p}.eir_server_owner.so_minor_id")));
        assert_eq!(server_owner.major_id, v.bytes(&format!("{p}.eir_server_owner.so_major_id")));
        assert_eq!(server_scope, v.bytes(&format!("{p}.eir_server_scope")));
        match (v.len(&format!("{p}.eir_server_impl_id")), impl_id) {
            (0, None) => {},
            (1, Some(id)) => {
                let i = format!("{p}.eir_server_impl_id[0]");
                assert_eq!(id.domain, v.string(&format!("{i}.nii_domain")));
                assert_eq!(id.name, v.string(&format!("{i}.nii_name")));
                assert_eq!(id.date, time(&v, &format!("{i}.nii_date")));
            },
            (n, got) => panic!("{n} impl ids decoded as {got:?}"),
        }
        v.finish();
    }
}

#[test]
fn create_session() {
    let p = "opcreate_session.csr_resok4";
    let (v, r) = res("OP_CREATE_SESSION", &[("opcreate_session.csr_status", "NFS4_OK"), (&format!("{p}.csr_fore_chan_attrs.ca_rdma_ird.#"), "1"), (&format!("{p}.csr_back_chan_attrs.ca_rdma_ird.#"), "0")]);
    assert_eq!(r.status, v.u32("opcreate_session.csr_status"));
    let ResOpData::CreateSession { sessionid, sequence, flags, fore_chan, back_chan } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(sessionid, v.fixed::<16>(&format!("{p}.csr_sessionid")));
    assert_eq!(sequence, v.u32(&format!("{p}.csr_sequence")));
    assert_eq!(flags, v.u32(&format!("{p}.csr_flags")));
    assert_eq!(fore_chan, channel(&v, &format!("{p}.csr_fore_chan_attrs")));
    assert_eq!(back_chan, channel(&v, &format!("{p}.csr_back_chan_attrs")));
    assert!(fore_chan.rdma_ird.is_some() && back_chan.rdma_ird.is_none());
    v.finish();
}

#[test]
fn get_dir_delegation_granted_and_unavailable() {
    let p = "opget_dir_delegation.gddr_res_non_fatal4";
    let (v, r) = res("OP_GET_DIR_DELEGATION", &[("opget_dir_delegation.gddr_status", "NFS4_OK"), (&format!("{p}.gddrnf_status"), "GDD4_OK")]);
    assert_eq!(r.status, v.u32("opget_dir_delegation.gddr_status"));
    assert_eq!(v.u32(&format!("{p}.gddrnf_status")), 0);
    let ResOpData::GetDirDelegation(GetDirDelegation4::Granted(d)) = r.data else { panic!("{:?}", r.data) };
    let ok = format!("{p}.gddrnf_resok4");
    assert_eq!(d.cookieverf, v.fixed::<8>(&format!("{ok}.gddr_cookieverf")));
    assert_eq!(d.stateid, sid(&v, &format!("{ok}.gddr_stateid")));
    assert_eq!(d.notification, v.words(&format!("{ok}.gddr_notification")));
    assert_eq!(d.child_attributes, v.words(&format!("{ok}.gddr_child_attributes")));
    assert_eq!(d.dir_attributes, v.words(&format!("{ok}.gddr_dir_attributes")));
    v.finish();

    let (v, r) = res("OP_GET_DIR_DELEGATION", &[("opget_dir_delegation.gddr_status", "NFS4_OK"), (&format!("{p}.gddrnf_status"), "GDD4_UNAVAIL")]);
    assert_eq!(r.status, v.u32("opget_dir_delegation.gddr_status"));
    assert_eq!(v.u32(&format!("{p}.gddrnf_status")), 1);
    let ResOpData::GetDirDelegation(GetDirDelegation4::Unavailable { will_signal_deleg_avail }) = r.data else { panic!("{:?}", r.data) };
    assert_eq!(will_signal_deleg_avail, v.bool(&format!("{p}.gddrnf_will_signal_deleg_avail")));
    v.finish();
}

#[test]
fn getdeviceinfo_and_its_too_small_reply() {
    let p = "opgetdeviceinfo.gdir_resok4";
    let (v, r) = res("OP_GETDEVICEINFO", &[("opgetdeviceinfo.gdir_status", "NFS4_OK")]);
    assert_eq!(r.status, v.u32("opgetdeviceinfo.gdir_status"));
    let ResOpData::GetDeviceInfo { device_addr, notification } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(device_addr.layout_type, LayoutType4::from_u32(v.u32(&format!("{p}.gdir_device_addr.da_layout_type"))));
    assert_eq!(device_addr.body, v.bytes(&format!("{p}.gdir_device_addr.da_addr_body")));
    assert_eq!(notification, v.words(&format!("{p}.gdir_notification")));
    v.finish();

    let (v, r) = res("OP_GETDEVICEINFO", &[("opgetdeviceinfo.gdir_status", "NFS4ERR_TOOSMALL")]);
    assert_eq!(r.status, v.u32("opgetdeviceinfo.gdir_status"));
    let ResOpData::DeviceInfoTooSmall { mincount } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(mincount, v.u32("opgetdeviceinfo.gdir_mincount"));
    v.finish();
}

#[test]
fn getdevicelist() {
    let p = "opgetdevicelist.gdlr_resok4";
    let (v, r) = res("OP_GETDEVICELIST", &[("opgetdevicelist.gdlr_status", "NFS4_OK"), (&format!("{p}.gdlr_deviceid_list.#"), "3")]);
    assert_eq!(r.status, v.u32("opgetdevicelist.gdlr_status"));
    let ResOpData::GetDeviceList { cookie, cookieverf, deviceid_list, eof } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(cookie, v.u64(&format!("{p}.gdlr_cookie")));
    assert_eq!(cookieverf, v.fixed::<8>(&format!("{p}.gdlr_cookieverf")));
    let ids: Vec<[u8; 16]> = (0..v.len(&format!("{p}.gdlr_deviceid_list"))).map(|i| v.fixed(&format!("{p}.gdlr_deviceid_list[{i}]"))).collect();
    assert_eq!(deviceid_list, ids);
    assert_eq!(eof, v.bool(&format!("{p}.gdlr_eof")));
    v.finish();
}

#[test]
fn layoutcommit_with_and_without_a_new_size() {
    for changed in ["TRUE", "FALSE"] {
        let p = "oplayoutcommit.locr_resok4.locr_newsize";
        let (v, r) = res("OP_LAYOUTCOMMIT", &[("oplayoutcommit.locr_status", "NFS4_OK"), (&format!("{p}.ns_sizechanged"), changed)]);
        assert_eq!(r.status, v.u32("oplayoutcommit.locr_status"));
        let ResOpData::Layoutcommit { new_size } = r.data else { panic!("{:?}", r.data) };
        let want = v.bool(&format!("{p}.ns_sizechanged")).then(|| v.u64(&format!("{p}.ns_size")));
        assert_eq!(new_size, want);
        v.finish();
    }
}

#[test]
fn layoutget_and_its_try_later_reply() {
    let p = "oplayoutget.logr_resok4";
    let (v, r) = res("OP_LAYOUTGET", &[("oplayoutget.logr_status", "NFS4_OK")]);
    assert_eq!(r.status, v.u32("oplayoutget.logr_status"));
    let ResOpData::Layoutget { return_on_close, stateid, layouts } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(return_on_close, v.bool(&format!("{p}.logr_return_on_close")));
    assert_eq!(stateid, sid(&v, &format!("{p}.logr_stateid")));
    assert_eq!(layouts.len(), v.len(&format!("{p}.logr_layout")));
    assert_eq!(layouts.len(), 2);
    for (i, got) in layouts.iter().enumerate() {
        let l = format!("{p}.logr_layout[{i}]");
        assert_eq!(got.offset, v.u64(&format!("{l}.lo_offset")));
        assert_eq!(got.length, v.u64(&format!("{l}.lo_length")));
        assert_eq!(got.iomode, LayoutIoMode4::from_u32(v.u32(&format!("{l}.lo_iomode"))));
        assert_eq!(got.layout_type, LayoutType4::from_u32(v.u32(&format!("{l}.lo_content.loc_type"))));
        assert_eq!(got.body, v.bytes(&format!("{l}.lo_content.loc_body")));
    }
    v.finish();

    let (v, r) = res("OP_LAYOUTGET", &[("oplayoutget.logr_status", "NFS4ERR_LAYOUTTRYLATER")]);
    assert_eq!(r.status, v.u32("oplayoutget.logr_status"));
    let ResOpData::LayoutTryLater { will_signal_layout_avail } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(will_signal_layout_avail, v.bool("oplayoutget.logr_will_signal_layout_avail"));
    v.finish();
}

#[test]
fn layoutreturn_with_and_without_a_stateid() {
    for present in ["TRUE", "FALSE"] {
        let p = "oplayoutreturn.lorr_stateid";
        let (v, r) = res("OP_LAYOUTRETURN", &[("oplayoutreturn.lorr_status", "NFS4_OK"), (&format!("{p}.lrs_present"), present)]);
        assert_eq!(r.status, v.u32("oplayoutreturn.lorr_status"));
        let ResOpData::Layoutreturn { stateid } = r.data else { panic!("{:?}", r.data) };
        let want = v.bool(&format!("{p}.lrs_present")).then(|| sid(&v, &format!("{p}.lrs_stateid")));
        assert_eq!(stateid, want);
        v.finish();
    }
}

#[test]
fn sequence() {
    let p = "opsequence.sr_resok4";
    let (v, r) = res("OP_SEQUENCE", &[("opsequence.sr_status", "NFS4_OK")]);
    assert_eq!(r.status, v.u32("opsequence.sr_status"));
    let ResOpData::Sequence { sessionid, sequenceid, slotid, highest_slotid, target_highest_slotid, status_flags } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(sessionid, v.fixed::<16>(&format!("{p}.sr_sessionid")));
    assert_eq!(sequenceid, v.u32(&format!("{p}.sr_sequenceid")));
    assert_eq!(slotid, v.u32(&format!("{p}.sr_slotid")));
    assert_eq!(highest_slotid, v.u32(&format!("{p}.sr_highest_slotid")));
    assert_eq!(target_highest_slotid, v.u32(&format!("{p}.sr_target_highest_slotid")));
    assert_eq!(status_flags, v.u32(&format!("{p}.sr_status_flags")));
    v.finish();
}

#[test]
fn set_ssv() {
    let (v, r) = res("OP_SET_SSV", &[("opset_ssv.ssr_status", "NFS4_OK")]);
    assert_eq!(r.status, v.u32("opset_ssv.ssr_status"));
    let ResOpData::SetSsv { digest } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(digest, v.bytes("opset_ssv.ssr_resok4.ssr_digest"));
    v.finish();
}

#[test]
fn test_stateid() {
    let (v, r) = res("OP_TEST_STATEID", &[("optest_stateid.tsr_status", "NFS4_OK"), ("optest_stateid.tsr_resok4.tsr_status_codes.#", "4")]);
    assert_eq!(r.status, v.u32("optest_stateid.tsr_status"));
    let ResOpData::TestStateid { status_codes } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(status_codes, v.words("optest_stateid.tsr_resok4.tsr_status_codes"));
    assert_eq!(status_codes.len(), 4);
    v.finish();
}

#[test]
fn want_delegation_with_every_outcome() {
    for arm in DELEGATION_ARMS {
        let owned = prefixed("opwant_delegation.wdr_resok4", arm);
        let mut choices: Vec<(&str, &str)> = owned.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        choices.push(("opwant_delegation.wdr_status", "NFS4_OK"));
        let (v, r) = res("OP_WANT_DELEGATION", &choices);
        assert_eq!(r.status, v.u32("opwant_delegation.wdr_status"));
        let ResOpData::WantDelegation(deleg) = r.data else { panic!("{:?}", r.data) };
        assert_eq!(deleg, delegation(&v, "opwant_delegation.wdr_resok4"), "{arm:?}");
        v.finish();
    }
}

// ---------------------------------------------------------------------------
// NFSv4.2
// ---------------------------------------------------------------------------

#[test]
fn copy_finished_running_and_refused() {
    for callbacks in ["0", "1"] {
        let p = "opcopy.cr_resok4";
        let (v, r) = res("OP_COPY", &[("opcopy.cr_status", "NFS4_OK"), (&format!("{p}.cr_response.wr_callback_id.#"), callbacks)]);
        assert_eq!(r.status, v.u32("opcopy.cr_status"));
        let ResOpData::CopyRes { response, requirements } = r.data else { panic!("{:?}", r.data) };
        assert_eq!(response, write_response(&v, &format!("{p}.cr_response")));
        assert_eq!(response.callback_id.is_some(), callbacks == "1");
        assert_eq!(requirements.consecutive, v.bool(&format!("{p}.cr_requirements.cr_consecutive")));
        assert_eq!(requirements.synchronous, v.bool(&format!("{p}.cr_requirements.cr_synchronous")));
        v.finish();
    }

    let (v, r) = res("OP_COPY", &[("opcopy.cr_status", "NFS4ERR_OFFLOAD_NO_REQS")]);
    assert_eq!(r.status, v.u32("opcopy.cr_status"));
    let ResOpData::CopyRequirements(req) = r.data else { panic!("{:?}", r.data) };
    assert_eq!(req.consecutive, v.bool("opcopy.cr_requirements.cr_consecutive"));
    assert_eq!(req.synchronous, v.bool("opcopy.cr_requirements.cr_synchronous"));
    v.finish();
}

#[test]
fn copy_notify() {
    let p = "opcopy_notify.resok4";
    let (v, r) =
        res("OP_COPY_NOTIFY", &[("opcopy_notify.cnr_status", "NFS4_OK"), (&format!("{p}.cnr_source_server.#"), "3"), (&format!("{p}.cnr_source_server[0].nl_type"), "NL4_NETADDR"), (&format!("{p}.cnr_source_server[1].nl_type"), "NL4_NAME"), (&format!("{p}.cnr_source_server[2].nl_type"), "NL4_URL")]);
    assert_eq!(r.status, v.u32("opcopy_notify.cnr_status"));
    let ResOpData::CopyNotify { lease_time, stateid, source_server } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(lease_time, time(&v, &format!("{p}.cnr_lease_time")));
    assert_eq!(stateid, sid(&v, &format!("{p}.cnr_stateid")));
    let want: Vec<Netloc4> = (0..v.len(&format!("{p}.cnr_source_server")))
        .map(|i| {
            let s = format!("{p}.cnr_source_server[{i}]");
            match v.u32(&format!("{s}.nl_type")) {
                1 => Netloc4::Name(v.string(&format!("{s}.nl_name"))),
                2 => Netloc4::Url(v.string(&format!("{s}.nl_url"))),
                3 => Netloc4::Netaddr(netaddr(&v, &format!("{s}.nl_addr"))),
                other => panic!("netloc_type4 {other}"),
            }
        })
        .collect();
    assert_eq!(source_server, want);
    v.finish();
}

#[test]
fn io_advise() {
    let (v, r) = res("OP_IO_ADVISE", &[("opio_advise.ior_status", "NFS4_OK")]);
    assert_eq!(r.status, v.u32("opio_advise.ior_status"));
    let ResOpData::IoAdvise { hints } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(hints, v.words("opio_advise.resok4.ior_hints"));
    v.finish();
}

#[test]
fn offload_status_running_and_complete() {
    for complete in ["0", "1"] {
        let p = "opoffload_status.osr_resok4";
        let (v, r) = res("OP_OFFLOAD_STATUS", &[("opoffload_status.osr_status", "NFS4_OK"), (&format!("{p}.osr_complete.#"), complete)]);
        assert_eq!(r.status, v.u32("opoffload_status.osr_status"));
        let ResOpData::OffloadStatus { count, complete: got } = r.data else { panic!("{:?}", r.data) };
        assert_eq!(count, v.u64(&format!("{p}.osr_count")));
        assert_eq!(got, v.words(&format!("{p}.osr_complete")).first().copied());
        assert_eq!(got.is_some(), complete == "1");
        v.finish();
    }
}

#[test]
fn read_plus_with_data_and_holes() {
    let p = "opread_plus.rp_resok4";
    let (v, r) = res(
        "OP_READ_PLUS",
        &[("opread_plus.rp_status", "NFS4_OK"), (&format!("{p}.rpr_contents.#"), "3"), (&format!("{p}.rpr_contents[0].rpc_content"), "NFS4_CONTENT_DATA"), (&format!("{p}.rpr_contents[1].rpc_content"), "NFS4_CONTENT_HOLE"), (&format!("{p}.rpr_contents[2].rpc_content"), "NFS4_CONTENT_DATA")],
    );
    assert_eq!(r.status, v.u32("opread_plus.rp_status"));
    let ResOpData::ReadPlus { eof, contents } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(eof, v.bool(&format!("{p}.rpr_eof")));
    let want: Vec<ReadPlusContent> = (0..v.len(&format!("{p}.rpr_contents")))
        .map(|i| {
            let c = format!("{p}.rpr_contents[{i}]");
            match v.u32(&format!("{c}.rpc_content")) {
                0 => ReadPlusContent::Data { offset: v.u64(&format!("{c}.rpc_data.d_offset")), data: v.bytes(&format!("{c}.rpc_data.d_data")) },
                1 => ReadPlusContent::Hole { offset: v.u64(&format!("{c}.rpc_hole.di_offset")), length: v.u64(&format!("{c}.rpc_hole.di_length")) },
                other => panic!("data_content4 {other}"),
            }
        })
        .collect();
    assert_eq!(contents, want);
    v.finish();
}

#[test]
fn seek() {
    let (v, r) = res("OP_SEEK", &[("opseek.sa_status", "NFS4_OK")]);
    assert_eq!(r.status, v.u32("opseek.sa_status"));
    let ResOpData::SeekRes { eof, offset } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(eof, v.bool("opseek.resok4.sr_eof"));
    assert_eq!(offset, v.u64("opseek.resok4.sr_offset"));
    v.finish();
}

#[test]
fn write_same() {
    for callbacks in ["0", "1"] {
        let (v, r) = res("OP_WRITE_SAME", &[("opwrite_same.wsr_status", "NFS4_OK"), ("opwrite_same.resok4.wr_callback_id.#", callbacks)]);
        assert_eq!(r.status, v.u32("opwrite_same.wsr_status"));
        let ResOpData::WriteSameRes { response } = r.data else { panic!("{:?}", r.data) };
        assert_eq!(response, write_response(&v, "opwrite_same.resok4"));
        v.finish();
    }
}

// ---------------------------------------------------------------------------
// Extended attributes (RFC 8276)
// ---------------------------------------------------------------------------

#[test]
fn getxattr_and_listxattrs() {
    let (v, r) = res("OP_GETXATTR", &[("opgetxattr.gxr_status", "NFS4_OK"), ("opgetxattr.gxr_value", "hex:00ff10")]);
    assert_eq!(r.status, v.u32("opgetxattr.gxr_status"));
    let ResOpData::Getxattr(value) = r.data else { panic!("{:?}", r.data) };
    assert_eq!(value, v.bytes("opgetxattr.gxr_value"));
    v.finish();

    let p = "oplistxattrs.lxr_value";
    let (v, r) = res("OP_LISTXATTRS", &[("oplistxattrs.lxr_status", "NFS4_OK"), (&format!("{p}.lxr_names.#"), "3")]);
    assert_eq!(r.status, v.u32("oplistxattrs.lxr_status"));
    let ResOpData::Listxattrs { cookie, names, eof } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(cookie, v.u64(&format!("{p}.lxr_cookie")));
    let want: Vec<Vec<u8>> = (0..v.len(&format!("{p}.lxr_names"))).map(|i| v.bytes(&format!("{p}.lxr_names[{i}]"))).collect();
    assert_eq!(names, want);
    assert_eq!(eof, v.bool(&format!("{p}.lxr_eof")));
    v.finish();

    // An attribute's name is a component4 (RFC 8276 sec. 8.1): one that is
    // not UTF-8 is listed as its bytes.
    let (v, r) = res("OP_LISTXATTRS", &[("oplistxattrs.lxr_status", "NFS4_OK"), (&format!("{p}.lxr_names.#"), "1"), (&format!("{p}.lxr_names[0]"), NOT_UTF8_HEX)]);
    assert_eq!(r.status, v.u32("oplistxattrs.lxr_status"));
    let ResOpData::Listxattrs { cookie, names, eof } = r.data else { panic!("{:?}", r.data) };
    assert_eq!(cookie, v.u64(&format!("{p}.lxr_cookie")));
    assert_eq!((v.len(&format!("{p}.lxr_names")), v.bytes(&format!("{p}.lxr_names[0]"))), (1, NOT_UTF8.to_vec()));
    assert_eq!(names, [NOT_UTF8.to_vec()]);
    assert_eq!(eof, v.bool(&format!("{p}.lxr_eof")));
    v.finish();
}

// ---------------------------------------------------------------------------
// Whole replies
// ---------------------------------------------------------------------------

/// A reply to PUTROOTFH + LOOKUP + GETFH in which the LOOKUP failed: the
/// server stops there, and the reply holds two results.
#[test]
fn a_compound_that_stopped_at_the_first_failure() {
    let v = spec().generate("COMPOUND4res", &[("status", "NFS4ERR_NOENT"), ("tag", "str:probe"), ("resarray.#", "2"), ("resarray[0].resop", "OP_PUTROOTFH"), ("resarray[0].opputrootfh.status", "NFS4_OK"), ("resarray[1].resop", "OP_LOOKUP"), ("resarray[1].oplookup.status", "NFS4ERR_NOENT")]);
    let (res, consumed) = CompoundRes::unpack(&mut &v.bytes[..]).unwrap();
    assert_eq!(consumed, v.bytes.len());
    assert_eq!(res.status, v.u32("status"));
    assert_eq!(res.tag, v.string("tag"));
    assert_eq!(res.results.len(), v.len("resarray"));
    assert_eq!((res.results[0].op_code, res.results[0].status), (v.u32("resarray[0].resop"), v.u32("resarray[0].opputrootfh.status")));
    assert_eq!((res.results[1].op_code, res.results[1].status), (v.u32("resarray[1].resop"), v.u32("resarray[1].oplookup.status")));
    v.finish();
}

/// A full reply: SEQUENCE, PUTFH, OPEN with a write delegation, GETFH.
#[test]
fn a_four_operation_compound() {
    let v = spec().generate(
        "COMPOUND4res",
        &[
            ("status", "NFS4_OK"),
            ("resarray.#", "4"),
            ("resarray[0].resop", "OP_SEQUENCE"),
            ("resarray[0].opsequence.sr_status", "NFS4_OK"),
            ("resarray[1].resop", "OP_PUTFH"),
            ("resarray[1].opputfh.status", "NFS4_OK"),
            ("resarray[2].resop", "OP_OPEN"),
            ("resarray[2].opopen.status", "NFS4_OK"),
            ("resarray[2].opopen.resok4.delegation.delegation_type", "OPEN_DELEGATE_WRITE"),
            ("resarray[2].opopen.resok4.delegation.write.space_limit.limitby", "NFS_LIMIT_BLOCKS"),
            ("resarray[3].resop", "OP_GETFH"),
            ("resarray[3].opgetfh.status", "NFS4_OK"),
        ],
    );
    let (res, consumed) = CompoundRes::unpack(&mut &v.bytes[..]).unwrap();
    assert_eq!(consumed, v.bytes.len(), "a mis-sized field anywhere desynchronises everything after it");
    assert_eq!(res.results.len(), 4);
    let ResOpData::Open { delegation: deleg, .. } = &res.results[2].data else { panic!("{:?}", res.results[2].data) };
    assert_eq!(deleg, &delegation(&v, "resarray[2].opopen.resok4.delegation"));
    let ResOpData::Fh(fh) = &res.results[3].data else { panic!("{:?}", res.results[3].data) };
    assert_eq!(fh, &v.bytes("resarray[3].opgetfh.resok4.object"));
    // The rest of this reply's fields are checked by the per-operation tests.
    v.skip("");
    v.finish();
}
