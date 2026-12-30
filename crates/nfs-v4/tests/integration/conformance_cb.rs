//! The callback program against the RFC XDR: every `CB_COMPOUND` operation's
//! arguments as the crate decodes them, and every result as it encodes them.

use nfs_v4::attr::Fsid4;
use nfs_v4::cb::{CbArgOp, CbCompoundArgs, CbCompoundRes, CbResData, CbResOp, DeviceNotification, DirNotification, LayoutRecall4, Notify4, OffloadInfo4, ReferringCall4, ReferringCallList4};
use nfs_v4::wire::{AttrRequest, Fattr4, LockOwner4, Nfs4Status, NfsAce4, OpenDelegation4, ReadDelegation4, SpaceLimit4, StableHow4, Stateid4, WhyNoDelegation4, WriteDelegation4};
use nfs_v4::wire_v41::{LayoutIoMode4, LayoutType4};
use nfs_v4::wire_v42::WriteResponse4;
use onc_xdr::{Pack, Unpack};

use crate::oracle::{Vector, spec};

/// A generated `nfs_cb_argop4` for `op`, and the crate's decoding of a
/// `CB_COMPOUND` request that holds it.
fn cb_args(op: &str, choices: &[(&str, &str)]) -> (Vector, CbArgOp) {
    let mut all = vec![("argop", op)];
    all.extend_from_slice(choices);
    let v = spec().generate("nfs_cb_argop4", &all);

    // CB_COMPOUND4args: tag "cb", minorversion 2, callback_ident 7, one op.
    let mut wire = vec![0, 0, 0, 2, b'c', b'b', 0, 0];
    wire.extend_from_slice(&2u32.to_be_bytes());
    wire.extend_from_slice(&7u32.to_be_bytes());
    wire.extend_from_slice(&1u32.to_be_bytes());
    wire.extend_from_slice(&v.bytes);

    let (args, consumed) = CbCompoundArgs::unpack(&mut &wire[..]).unwrap_or_else(|e| panic!("{op}: {e}"));
    assert_eq!(consumed, wire.len(), "{op}: the decoder left {} bytes of the request unread", wire.len() - consumed);
    assert_eq!((args.tag.as_str(), args.minorversion, args.callback_ident), ("cb", 2, 7));
    assert_eq!(args.ops.len(), 1, "{op}");
    let decoded = args.ops.into_iter().next().unwrap();
    assert_eq!(decoded.opnum(), v.u32("argop"), "{op}");
    (v, decoded)
}

fn sid(v: &Vector, path: &str) -> Stateid4 {
    Stateid4 { seqid: v.u32(&format!("{path}.seqid")), other: v.fixed(&format!("{path}.other")) }
}

fn ace(v: &Vector, path: &str) -> NfsAce4 {
    NfsAce4 { ace_type: v.u32(&format!("{path}.type")), flag: v.u32(&format!("{path}.flag")), access_mask: v.u32(&format!("{path}.access_mask")), who: v.string(&format!("{path}.who")) }
}

fn write_response(v: &Vector, path: &str) -> WriteResponse4 {
    let callback_id = (v.len(&format!("{path}.wr_callback_id")) == 1).then(|| sid(v, &format!("{path}.wr_callback_id[0]")));
    WriteResponse4 { callback_id, count: v.u64(&format!("{path}.wr_count")), committed: StableHow4::from_u32(v.u32(&format!("{path}.wr_committed"))), writeverf: v.fixed(&format!("{path}.wr_writeverf")) }
}

// ---------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------

#[test]
fn cb_getattr() {
    let (v, op) = cb_args("OP_CB_GETATTR", &[]);
    let CbArgOp::Getattr { fh, attr_request } = op else { panic!("{op:?}") };
    assert_eq!(fh, v.bytes("opcbgetattr.fh"));
    assert_eq!(attr_request, AttrRequest { words: v.words("opcbgetattr.attr_request") });
    v.finish();
}

#[test]
fn cb_recall() {
    let (v, op) = cb_args("OP_CB_RECALL", &[]);
    let CbArgOp::Recall { stateid, truncate, fh } = op else { panic!("{op:?}") };
    assert_eq!(stateid, sid(&v, "opcbrecall.stateid"));
    assert_eq!(truncate, v.bool("opcbrecall.truncate"));
    assert_eq!(fh, v.bytes("opcbrecall.fh"));
    v.finish();
}

#[test]
fn cb_layoutrecall_of_a_file_a_filesystem_and_everything() {
    for kind in ["LAYOUTRECALL4_FILE", "LAYOUTRECALL4_FSID", "LAYOUTRECALL4_ALL"] {
        let p = "opcblayoutrecall";
        let (v, op) = cb_args("OP_CB_LAYOUTRECALL", &[(&format!("{p}.clora_recall.lor_recalltype"), kind)]);
        let CbArgOp::LayoutRecall { layout_type, iomode, changed, recall } = op else { panic!("{op:?}") };
        assert_eq!(layout_type, LayoutType4::from_u32(v.u32(&format!("{p}.clora_type"))));
        assert_eq!(iomode, LayoutIoMode4::from_u32(v.u32(&format!("{p}.clora_iomode"))));
        assert_eq!(changed, v.bool(&format!("{p}.clora_changed")));
        let r = format!("{p}.clora_recall");
        let want = match v.u32(&format!("{r}.lor_recalltype")) {
            1 => LayoutRecall4::File { fh: v.bytes(&format!("{r}.lor_layout.lor_fh")), offset: v.u64(&format!("{r}.lor_layout.lor_offset")), length: v.u64(&format!("{r}.lor_layout.lor_length")), stateid: sid(&v, &format!("{r}.lor_layout.lor_stateid")) },
            2 => LayoutRecall4::Fsid(Fsid4 { major: v.u64(&format!("{r}.lor_fsid.major")), minor: v.u64(&format!("{r}.lor_fsid.minor")) }),
            3 => LayoutRecall4::All,
            other => panic!("layoutrecall_type4 {other}"),
        };
        assert_eq!(recall, want);
        v.finish();
    }
}

fn notifies(v: &Vector, path: &str) -> Vec<Notify4> {
    (0..v.len(path)).map(|i| Notify4 { mask: v.words(&format!("{path}[{i}].notify_mask")), vals: v.bytes(&format!("{path}[{i}].notify_vals")) }).collect()
}

#[test]
fn cb_notify() {
    let (v, op) = cb_args("OP_CB_NOTIFY", &[("opcbnotify.cna_changes.#", "3")]);
    let CbArgOp::Notify { stateid, fh, changes } = op else { panic!("{op:?}") };
    assert_eq!(stateid, sid(&v, "opcbnotify.cna_stateid"));
    assert_eq!(fh, v.bytes("opcbnotify.cna_fh"));
    assert_eq!(changes, notifies(&v, "opcbnotify.cna_changes"));
    assert_eq!(changes.len(), 3);
    v.finish();
}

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
            OpenDelegation4::NoneExt { why, will_notify: false }
        },
        other => panic!("open_delegation_type4 {other}"),
    }
}

#[test]
fn cb_push_deleg_with_every_delegation() {
    let d = "opcbpush_deleg.cpda_delegation";
    for arm in [
        vec![("delegation_type", "OPEN_DELEGATE_NONE")],
        vec![("delegation_type", "OPEN_DELEGATE_READ")],
        vec![("delegation_type", "OPEN_DELEGATE_WRITE"), ("write.space_limit.limitby", "NFS_LIMIT_BLOCKS")],
        vec![("delegation_type", "OPEN_DELEGATE_NONE_EXT"), ("od_whynone.ond_why", "WND4_NOT_SUPP_FTYPE")],
    ] {
        let owned: Vec<(String, &str)> = arm.iter().map(|(k, val)| (format!("{d}.{k}"), *val)).collect();
        let choices: Vec<(&str, &str)> = owned.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        let (v, op) = cb_args("OP_CB_PUSH_DELEG", &choices);
        let CbArgOp::PushDeleg { fh, delegation: got } = op else { panic!("{op:?}") };
        assert_eq!(fh, v.bytes("opcbpush_deleg.cpda_fh"));
        assert_eq!(got, delegation(&v, d), "{arm:?}");
        v.finish();
    }
}

#[test]
fn cb_recall_any_and_recallable_obj_avail() {
    let (v, op) = cb_args("OP_CB_RECALL_ANY", &[]);
    let CbArgOp::RecallAny { objects_to_keep, type_mask } = op else { panic!("{op:?}") };
    assert_eq!(objects_to_keep, v.u32("opcbrecall_any.craa_objects_to_keep"));
    assert_eq!(type_mask, v.words("opcbrecall_any.craa_type_mask"));
    v.finish();

    let (v, op) = cb_args("OP_CB_RECALLABLE_OBJ_AVAIL", &[]);
    let CbArgOp::RecallableObjAvail { objects_to_keep, type_mask } = op else { panic!("{op:?}") };
    assert_eq!(objects_to_keep, v.u32("opcbrecallable_obj_avail.craa_objects_to_keep"));
    assert_eq!(type_mask, v.words("opcbrecallable_obj_avail.craa_type_mask"));
    v.finish();
}

#[test]
fn cb_recall_slot_and_wants_cancelled() {
    let (v, op) = cb_args("OP_CB_RECALL_SLOT", &[]);
    let CbArgOp::RecallSlot { target_highest_slotid } = op else { panic!("{op:?}") };
    assert_eq!(target_highest_slotid, v.u32("opcbrecall_slot.rsa_target_highest_slotid"));
    v.finish();

    let (v, op) = cb_args("OP_CB_WANTS_CANCELLED", &[]);
    let CbArgOp::WantsCancelled { contended_wants_cancelled, resourced_wants_cancelled } = op else { panic!("{op:?}") };
    assert_eq!(contended_wants_cancelled, v.bool("opcbwants_cancelled.cwca_contended_wants_cancelled"));
    assert_eq!(resourced_wants_cancelled, v.bool("opcbwants_cancelled.cwca_resourced_wants_cancelled"));
    v.finish();
}

#[test]
fn cb_sequence_with_referring_calls() {
    let p = "opcbsequence";
    let (v, op) = cb_args("OP_CB_SEQUENCE", &[(&format!("{p}.csa_referring_call_lists.#"), "2"), (&format!("{p}.csa_referring_call_lists[1].rcl_referring_calls.#"), "3")]);
    let CbArgOp::Sequence { sessionid, sequenceid, slotid, highest_slotid, cachethis, referring_call_lists } = op else { panic!("{op:?}") };
    assert_eq!(sessionid, v.fixed::<16>(&format!("{p}.csa_sessionid")));
    assert_eq!(sequenceid, v.u32(&format!("{p}.csa_sequenceid")));
    assert_eq!(slotid, v.u32(&format!("{p}.csa_slotid")));
    assert_eq!(highest_slotid, v.u32(&format!("{p}.csa_highest_slotid")));
    assert_eq!(cachethis, v.bool(&format!("{p}.csa_cachethis")));
    let want: Vec<ReferringCallList4> = (0..v.len(&format!("{p}.csa_referring_call_lists")))
        .map(|i| {
            let l = format!("{p}.csa_referring_call_lists[{i}]");
            let calls = (0..v.len(&format!("{l}.rcl_referring_calls"))).map(|j| ReferringCall4 { sequenceid: v.u32(&format!("{l}.rcl_referring_calls[{j}].rc_sequenceid")), slotid: v.u32(&format!("{l}.rcl_referring_calls[{j}].rc_slotid")) }).collect();
            ReferringCallList4 { sessionid: v.fixed(&format!("{l}.rcl_sessionid")), calls }
        })
        .collect();
    assert_eq!(referring_call_lists, want);
    assert_eq!(referring_call_lists[1].calls.len(), 3);
    v.finish();
}

#[test]
fn cb_notify_lock() {
    let (v, op) = cb_args("OP_CB_NOTIFY_LOCK", &[]);
    let CbArgOp::NotifyLock { fh, lock_owner } = op else { panic!("{op:?}") };
    assert_eq!(fh, v.bytes("opcbnotify_lock.cnla_fh"));
    assert_eq!(lock_owner, LockOwner4 { clientid: v.u64("opcbnotify_lock.cnla_lock_owner.clientid"), owner: v.bytes("opcbnotify_lock.cnla_lock_owner.owner") });
    v.finish();
}

#[test]
fn cb_notify_deviceid() {
    let (v, op) = cb_args("OP_CB_NOTIFY_DEVICEID", &[]);
    let CbArgOp::NotifyDeviceid { changes } = op else { panic!("{op:?}") };
    assert_eq!(changes, notifies(&v, "opcbnotify_deviceid.cnda_changes"));
    v.finish();
}

#[test]
fn cb_offload_finished_and_failed() {
    let p = "opcboffload";
    let (v, op) = cb_args("OP_CB_OFFLOAD", &[(&format!("{p}.coa_offload_info.coa_status"), "NFS4_OK")]);
    let CbArgOp::Offload { fh, stateid, info } = op else { panic!("{op:?}") };
    assert_eq!(fh, v.bytes(&format!("{p}.coa_fh")));
    assert_eq!(stateid, sid(&v, &format!("{p}.coa_stateid")));
    assert_eq!(v.u32(&format!("{p}.coa_offload_info.coa_status")), 0);
    assert_eq!(info, OffloadInfo4::Done(write_response(&v, &format!("{p}.coa_offload_info.coa_resok4"))));
    v.finish();

    let (v, op) = cb_args("OP_CB_OFFLOAD", &[(&format!("{p}.coa_offload_info.coa_status"), "NFS4ERR_NOSPC")]);
    let CbArgOp::Offload { fh, stateid, info } = op else { panic!("{op:?}") };
    assert_eq!(fh, v.bytes(&format!("{p}.coa_fh")));
    assert_eq!(stateid, sid(&v, &format!("{p}.coa_stateid")));
    assert_eq!(info, OffloadInfo4::Failed { status: Nfs4Status::from_u32(v.u32(&format!("{p}.coa_offload_info.coa_status"))), bytes_copied: v.u64(&format!("{p}.coa_offload_info.coa_bytes_copied")) });
    assert_eq!(info, OffloadInfo4::Failed { status: Nfs4Status::NoSpc, bytes_copied: v.u64(&format!("{p}.coa_offload_info.coa_bytes_copied")) });
    v.finish();
}

/// Every callback operation the RFCs define is named by a test above.
#[test]
fn every_callback_operation_is_covered() {
    let source = include_str!("conformance_cb.rs");
    for op in spec().union_labels("nfs_cb_argop4") {
        let name = spec().enum_name("nfs_cb_opnum4", op).unwrap();
        if name != "OP_CB_ILLEGAL" {
            assert!(source.contains(&format!("cb_args(\"{name}\"")), "{name} has no argument test");
        }
    }
    // The operation numbers and the program number are the RFC's.
    for (name, value) in [
        ("OP_CB_GETATTR", nfs_v4::cb::OP_CB_GETATTR),
        ("OP_CB_RECALL", nfs_v4::cb::OP_CB_RECALL),
        ("OP_CB_LAYOUTRECALL", nfs_v4::cb::OP_CB_LAYOUTRECALL),
        ("OP_CB_NOTIFY", nfs_v4::cb::OP_CB_NOTIFY),
        ("OP_CB_PUSH_DELEG", nfs_v4::cb::OP_CB_PUSH_DELEG),
        ("OP_CB_RECALL_ANY", nfs_v4::cb::OP_CB_RECALL_ANY),
        ("OP_CB_RECALLABLE_OBJ_AVAIL", nfs_v4::cb::OP_CB_RECALLABLE_OBJ_AVAIL),
        ("OP_CB_RECALL_SLOT", nfs_v4::cb::OP_CB_RECALL_SLOT),
        ("OP_CB_SEQUENCE", nfs_v4::cb::OP_CB_SEQUENCE),
        ("OP_CB_WANTS_CANCELLED", nfs_v4::cb::OP_CB_WANTS_CANCELLED),
        ("OP_CB_NOTIFY_LOCK", nfs_v4::cb::OP_CB_NOTIFY_LOCK),
        ("OP_CB_NOTIFY_DEVICEID", nfs_v4::cb::OP_CB_NOTIFY_DEVICEID),
        ("OP_CB_OFFLOAD", nfs_v4::cb::OP_CB_OFFLOAD),
        ("OP_CB_ILLEGAL", nfs_v4::cb::OP_CB_ILLEGAL),
    ] {
        assert_eq!(spec().constant(name), i128::from(value), "{name}");
    }
}

// ---------------------------------------------------------------------------
// The bodies nested inside a notification
// ---------------------------------------------------------------------------

/// `field` under `path`, where an empty `path` is the root of the vector.
fn at(path: &str, field: &str) -> String {
    if path.is_empty() { field.to_owned() } else { format!("{path}.{field}") }
}

/// What the RFC's `notify_entry4` at `path` should decode to.
fn entry(v: &Vector, path: &str) -> nfs_v4::cb::NotifyEntry4 {
    nfs_v4::cb::NotifyEntry4 { file: v.bytes(&at(path, "ne_file")), attrs: Fattr4 { bitmap: AttrRequest { words: v.words(&at(path, "ne_attrs.attrmask")) }, attrvals: v.bytes(&at(path, "ne_attrs.attr_vals")) } }
}

fn remove(v: &Vector, path: &str) -> nfs_v4::cb::NotifyRemove4 {
    nfs_v4::cb::NotifyRemove4 { old_entry: entry(v, &at(path, "nrm_old_entry")), old_entry_cookie: v.u64(&at(path, "nrm_old_entry_cookie")) }
}

fn add(v: &Vector, path: &str) -> nfs_v4::cb::NotifyAdd4 {
    let one = |name: &str| v.len(&at(path, name)) == 1;
    nfs_v4::cb::NotifyAdd4 {
        old_entry: one("nad_old_entry").then(|| remove(v, &at(path, "nad_old_entry[0]"))),
        new_entry: entry(v, &at(path, "nad_new_entry")),
        new_entry_cookie: one("nad_new_entry_cookie").then(|| v.u64(&at(path, "nad_new_entry_cookie[0]"))),
        prev_entry: one("nad_prev_entry").then(|| nfs_v4::cb::PrevEntry4 { prev_entry: entry(v, &at(path, "nad_prev_entry[0].pe_prev_entry")), prev_entry_cookie: v.u64(&at(path, "nad_prev_entry[0].pe_prev_entry_cookie")) }),
        last_entry: v.bool(&at(path, "nad_last_entry")),
    }
}

fn one_change(bit: u32, vals: &[u8]) -> DirNotification {
    let mut changes = Notify4 { mask: vec![1 << bit], vals: vals.to_vec() }.dir_changes().unwrap_or_else(|e| panic!("notify type {bit}: {e}"));
    assert_eq!(changes.len(), 1);
    changes.remove(0)
}

#[test]
fn directory_notifications_of_every_type() {
    let s = spec();
    // NOTIFY4_CHANGE_CHILD_ATTRS (0) and NOTIFY4_CHANGE_DIR_ATTRS (1).
    for bit in [0, 1] {
        let v = s.generate("notify_attr4", &[]);
        let want = entry(&v, "na_changed_entry");
        match one_change(bit, &v.bytes) {
            DirNotification::ChangeChildAttrs(got) if bit == 0 => assert_eq!(got, want),
            DirNotification::ChangeDirAttrs(got) if bit == 1 => assert_eq!(got, want),
            other => panic!("bit {bit} decoded as {other:?}"),
        }
        v.finish();
    }

    // NOTIFY4_REMOVE_ENTRY (2).
    let v = s.generate("notify_remove4", &[]);
    assert_eq!(one_change(2, &v.bytes), DirNotification::RemoveEntry(remove(&v, "")));
    v.finish();

    // An entry whose name is not UTF-8 is named by its bytes, the ones a
    // READDIR of the directory listed (RFC 8881 sec. 14.4).
    let v = s.generate("notify_remove4", &[("nrm_old_entry.ne_file", "hex:636166e9ff")]);
    let DirNotification::RemoveEntry(gone) = one_change(2, &v.bytes) else { panic!("a removal") };
    assert_eq!(gone.old_entry.file, b"caf\xe9\xff");
    assert_eq!(gone, remove(&v, ""));
    v.finish();

    // NOTIFY4_ADD_ENTRY (3), with and without its three optional parts.
    for count in ["0", "1"] {
        let v = s.generate("notify_add4", &[("nad_old_entry.#", count), ("nad_new_entry_cookie.#", count), ("nad_prev_entry.#", count)]);
        assert_eq!(one_change(3, &v.bytes), DirNotification::AddEntry(add(&v, "")));
        v.finish();
    }

    // NOTIFY4_RENAME_ENTRY (4).
    let v = s.generate("notify_rename4", &[]);
    let DirNotification::RenameEntry { old_entry, new_entry } = one_change(4, &v.bytes) else { panic!("rename") };
    assert_eq!(old_entry, remove(&v, "nrn_old_entry"));
    assert_eq!(new_entry, add(&v, "nrn_new_entry"));
    v.finish();

    // NOTIFY4_CHANGE_COOKIE_VERIFIER (5).
    let v = s.generate("notify_verifier4", &[]);
    assert_eq!(one_change(5, &v.bytes), DirNotification::ChangeCookieVerifier { old: v.fixed("nv_old_cookieverf"), new: v.fixed("nv_new_cookieverf") });
    v.finish();

    // Two kinds in one notification: the values follow in bit order.
    let removed = s.generate("notify_remove4", &[]);
    let verifier = s.generate("notify_verifier4", &[]);
    let both = Notify4 { mask: vec![(1 << 2) | (1 << 5)], vals: [removed.bytes.clone(), verifier.bytes.clone()].concat() };
    let changes = both.dir_changes().unwrap();
    assert!(matches!(changes.as_slice(), [DirNotification::RemoveEntry(_), DirNotification::ChangeCookieVerifier { .. }]));

    // A type the RFC does not define, and values that do not fill the opaque.
    assert!(Notify4 { mask: vec![1 << 6], vals: vec![] }.dir_changes().is_err());
    assert!(Notify4 { mask: vec![1 << 5], vals: vec![0; 20] }.dir_changes().is_err());
}

#[test]
fn device_notifications() {
    let s = spec();
    let v = s.generate("notify_deviceid_change4", &[]);
    let got = Notify4 { mask: vec![1 << 1], vals: v.bytes.clone() }.device_changes().unwrap();
    assert_eq!(got, [DeviceNotification::Change { layout_type: LayoutType4::from_u32(v.u32("ndc_layouttype")), deviceid: v.fixed("ndc_deviceid"), immediate: v.bool("ndc_immediate") }]);
    v.finish();

    let v = s.generate("notify_deviceid_delete4", &[]);
    let got = Notify4 { mask: vec![1 << 2], vals: v.bytes.clone() }.device_changes().unwrap();
    assert_eq!(got, [DeviceNotification::Delete { layout_type: LayoutType4::from_u32(v.u32("ndd_layouttype")), deviceid: v.fixed("ndd_deviceid") }]);
    v.finish();
}

// ---------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------

/// Encode `res` and require the bytes to be the oracle's `CB_COMPOUND4res`.
fn check_res(v: &Vector, res: &CbCompoundRes) {
    let mut buf = Vec::new();
    assert_eq!(res.pack(&mut buf).unwrap(), buf.len());
    assert_eq!(res.packed_size(), buf.len());
    v.assert_encoding(&buf);
    v.finish();
}

#[test]
fn cb_compound_reply_with_sequence_and_getattr() {
    let attrs = "resarray[1].opcbgetattr.resok4.obj_attributes";
    let v = spec().generate(
        "CB_COMPOUND4res",
        &[
            ("status", "NFS4_OK"),
            ("tag", "str:cb"),
            ("resarray.#", "3"),
            ("resarray[0].resop", "OP_CB_SEQUENCE"),
            ("resarray[0].opcbsequence.csr_status", "NFS4_OK"),
            ("resarray[1].resop", "OP_CB_GETATTR"),
            ("resarray[1].opcbgetattr.status", "NFS4_OK"),
            (&format!("{attrs}.attrmask.#"), "1"),
            (&format!("{attrs}.attrmask[0]"), "=0x18"),
            (&format!("{attrs}.attr_vals"), "hex:000000000000004d0000000000001000"),
            ("resarray[2].resop", "OP_CB_RECALL"),
            ("resarray[2].opcbrecall.status", "NFS4_OK"),
        ],
    );
    let s = "resarray[0].opcbsequence.csr_resok4";
    let res = CbCompoundRes {
        status: Nfs4Status::from_u32(v.u32("status")),
        tag: v.string("tag"),
        results: vec![
            CbResOp {
                opnum: v.u32("resarray[0].resop"),
                status: Nfs4Status::from_u32(v.u32("resarray[0].opcbsequence.csr_status")),
                data: CbResData::Sequence {
                    sessionid: v.fixed(&format!("{s}.csr_sessionid")),
                    sequenceid: v.u32(&format!("{s}.csr_sequenceid")),
                    slotid: v.u32(&format!("{s}.csr_slotid")),
                    highest_slotid: v.u32(&format!("{s}.csr_highest_slotid")),
                    target_highest_slotid: v.u32(&format!("{s}.csr_target_highest_slotid")),
                },
            },
            CbResOp { opnum: v.u32("resarray[1].resop"), status: Nfs4Status::from_u32(v.u32("resarray[1].opcbgetattr.status")), data: CbResData::Getattr(Fattr4 { bitmap: AttrRequest { words: v.words(&format!("{attrs}.attrmask")) }, attrvals: v.bytes(&format!("{attrs}.attr_vals")) }) },
            CbResOp::status(v.u32("resarray[2].resop"), Nfs4Status::from_u32(v.u32("resarray[2].opcbrecall.status"))),
        ],
    };
    assert_eq!(v.len("resarray"), 3);
    check_res(&v, &res);
}

/// Every status-only callback result, succeeding and failing.
#[test]
fn status_only_callback_results() {
    for (op, arm, field) in [
        ("OP_CB_RECALL", "opcbrecall", "status"),
        ("OP_CB_LAYOUTRECALL", "opcblayoutrecall", "clorr_status"),
        ("OP_CB_NOTIFY", "opcbnotify", "cnr_status"),
        ("OP_CB_PUSH_DELEG", "opcbpush_deleg", "cpdr_status"),
        ("OP_CB_RECALL_ANY", "opcbrecall_any", "crar_status"),
        ("OP_CB_RECALLABLE_OBJ_AVAIL", "opcbrecallable_obj_avail", "croa_status"),
        ("OP_CB_RECALL_SLOT", "opcbrecall_slot", "rsr_status"),
        ("OP_CB_WANTS_CANCELLED", "opcbwants_cancelled", "cwcr_status"),
        ("OP_CB_NOTIFY_LOCK", "opcbnotify_lock", "cnlr_status"),
        ("OP_CB_NOTIFY_DEVICEID", "opcbnotify_deviceid", "cndr_status"),
        ("OP_CB_OFFLOAD", "opcboffload", "cor_status"),
        ("OP_CB_ILLEGAL", "opcbillegal", "status"),
    ] {
        for status in ["NFS4_OK", "NFS4ERR_NOTSUPP", "NFS4ERR_BAD_STATEID"] {
            let path = format!("resarray[0].{arm}.{field}");
            let v = spec().generate("CB_COMPOUND4res", &[("status", status), ("resarray.#", "1"), ("resarray[0].resop", op), (&path, status)]);
            let res = CbCompoundRes { status: Nfs4Status::from_u32(v.u32("status")), tag: v.string("tag"), results: vec![CbResOp::status(v.u32("resarray[0].resop"), Nfs4Status::from_u32(v.u32(&path)))] };
            assert_eq!(v.len("resarray"), 1);
            check_res(&v, &res);
        }
    }
}

/// A failed CB_GETATTR or CB_SEQUENCE carries no body, even if the caller
/// left one in the result.
#[test]
fn a_failed_callback_result_carries_no_body() {
    for (op, path) in [("OP_CB_GETATTR", "resarray[0].opcbgetattr.status"), ("OP_CB_SEQUENCE", "resarray[0].opcbsequence.csr_status")] {
        let v = spec().generate("CB_COMPOUND4res", &[("status", "NFS4ERR_BADHANDLE"), ("resarray.#", "1"), ("resarray[0].resop", op), (path, "NFS4ERR_BADHANDLE")]);
        let stale_body = if op == "OP_CB_GETATTR" { CbResData::Getattr(Fattr4::default()) } else { CbResData::Sequence { sessionid: [1; 16], sequenceid: 1, slotid: 0, highest_slotid: 0, target_highest_slotid: 0 } };
        let res = CbCompoundRes { status: Nfs4Status::from_u32(v.u32("status")), tag: v.string("tag"), results: vec![CbResOp { opnum: v.u32("resarray[0].resop"), status: Nfs4Status::from_u32(v.u32(path)), data: stale_body }] };
        assert_eq!(v.len("resarray"), 1);
        check_res(&v, &res);
    }
}
