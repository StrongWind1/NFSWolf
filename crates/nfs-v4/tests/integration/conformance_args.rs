//! Every operation's arguments, encoded by the crate and checked against the
//! RFC XDR.
//!
//! Each test asks the oracle for a valid `nfs_argop4`, builds the matching
//! `ArgOp` from the generated field values, and requires the crate's bytes to
//! equal the oracle's. `finish()` then fails if any field the RFC defines was
//! never read, so an argument the crate has no way to express cannot pass.

use nfs_v4::ops::{ArgOp, CompoundBuilder};
use nfs_v4::wire::{AttrRequest, CreateHow4, CreateType4, Fattr4, LockOwner4, LockType4, Locker4, Netaddr4, NfsTime4, OpenClaim4, OpenDelegationType4, OpenFlag4, OpenOwner4, StableHow4, Stateid4};
use nfs_v4::wire_v41::{AuthSysParms, CallbackSecParms4, ChannelAttrs4, ChannelDirFromClient4, DelegClaim4, GssCbHandles4, LayoutIoMode4, LayoutReturn4, LayoutReturnFile4, LayoutType4, LayoutUpdate4, NfsImplId4, SsvSpParms4, StateProtect4A, StateProtectOps4};
use nfs_v4::wire_v42::{AppDataBlock4, DataContent4, DeviceError4, IoInfo4, Netloc4, SetxattrOption4};
use onc_xdr::Pack;

use crate::oracle::{Vector, spec};

/// A generated `nfs_argop4` for `op`.
fn args(op: &str, choices: &[(&str, &str)]) -> Vector {
    let mut all = vec![("argop", op)];
    all.extend_from_slice(choices);
    spec().generate("nfs_argop4", &all)
}

/// The crate's encoding of `op` must be exactly `v`, with every field read.
fn check(v: &Vector, op: &ArgOp) {
    let mut buf = Vec::new();
    let written = op.pack(&mut buf).expect("pack");
    assert_eq!(written, buf.len(), "{op:?}: pack() returned a count that is not what it wrote");
    assert_eq!(op.packed_size(), buf.len(), "{op:?}: packed_size() disagrees with pack()");
    assert_eq!(v.u32("argop"), op.opcode());
    v.assert_encoding(&buf);
    v.finish();
}

fn sid(v: &Vector, path: &str) -> Stateid4 {
    Stateid4 { seqid: v.u32(&format!("{path}.seqid")), other: v.fixed(&format!("{path}.other")) }
}

fn time(v: &Vector, path: &str) -> NfsTime4 {
    NfsTime4 { seconds: v.i64(&format!("{path}.seconds")), nseconds: v.u32(&format!("{path}.nseconds")) }
}

fn fattr(v: &Vector, path: &str) -> Fattr4 {
    Fattr4 { bitmap: AttrRequest { words: v.words(&format!("{path}.attrmask")) }, attrvals: v.bytes(&format!("{path}.attr_vals")) }
}

fn lock_owner(v: &Vector, path: &str) -> LockOwner4 {
    LockOwner4 { clientid: v.u64(&format!("{path}.clientid")), owner: v.bytes(&format!("{path}.owner")) }
}

fn netaddr(v: &Vector, path: &str) -> Netaddr4 {
    Netaddr4 { netid: v.string(&format!("{path}.na_r_netid")), addr: v.string(&format!("{path}.na_r_addr")) }
}

fn netloc(v: &Vector, path: &str) -> Netloc4 {
    match v.u32(&format!("{path}.nl_type")) {
        1 => Netloc4::Name(v.string(&format!("{path}.nl_name"))),
        2 => Netloc4::Url(v.string(&format!("{path}.nl_url"))),
        3 => Netloc4::Netaddr(netaddr(v, &format!("{path}.nl_addr"))),
        other => panic!("netloc type {other}"),
    }
}

/// A non-empty fattr4: two bitmap words and eight bytes of values.
const FATTR: [(&str, &str); 3] = [("attrmask.#", "2"), ("attrmask[0]", "=0x10"), ("attr_vals", "hex:0000000000000007")];

fn with_fattr<'a>(prefix: &'a str, extra: &[(&'a str, &'a str)], keys: &'a mut Vec<String>) -> Vec<(&'a str, &'a str)> {
    for (k, _) in FATTR {
        keys.push(format!("{prefix}.{k}"));
    }
    let mut out: Vec<(&str, &str)> = extra.to_vec();
    for (key, (_, val)) in keys.iter().zip(FATTR) {
        out.push((key.as_str(), val));
    }
    out
}

// ---------------------------------------------------------------------------
// NFSv4.0
// ---------------------------------------------------------------------------

#[test]
fn void_operations() {
    for (name, op) in [("OP_GETFH", ArgOp::Getfh), ("OP_LOOKUPP", ArgOp::Lookupp), ("OP_PUTPUBFH", ArgOp::Putpubfh), ("OP_PUTROOTFH", ArgOp::Putrootfh), ("OP_READLINK", ArgOp::Readlink), ("OP_RESTOREFH", ArgOp::Restorefh), ("OP_SAVEFH", ArgOp::Savefh), ("OP_ILLEGAL", ArgOp::Illegal)] {
        check(&args(name, &[]), &op);
    }
}

#[test]
fn access() {
    let v = args("OP_ACCESS", &[]);
    check(&v, &ArgOp::Access { access: v.u32("opaccess.access") });
}

#[test]
fn close() {
    let v = args("OP_CLOSE", &[]);
    check(&v, &ArgOp::Close { seqid: v.u32("opclose.seqid"), stateid: sid(&v, "opclose.open_stateid") });
}

#[test]
fn commit() {
    let v = args("OP_COMMIT", &[]);
    check(&v, &ArgOp::Commit { offset: v.u64("opcommit.offset"), count: v.u32("opcommit.count") });
}

#[test]
fn create_every_object_type() {
    for kind in ["NF4LNK", "NF4BLK", "NF4CHR", "NF4SOCK", "NF4FIFO", "NF4DIR"] {
        let mut keys = Vec::new();
        let choices = with_fattr("opcreate.createattrs", &[("opcreate.objtype.type", kind)], &mut keys);
        let v = args("OP_CREATE", &choices);
        let objtype = match v.u32("opcreate.objtype.type") {
            2 => CreateType4::Dir,
            3 => CreateType4::Blk { specdata1: v.u32("opcreate.objtype.devdata.specdata1"), specdata2: v.u32("opcreate.objtype.devdata.specdata2") },
            4 => CreateType4::Chr { specdata1: v.u32("opcreate.objtype.devdata.specdata1"), specdata2: v.u32("opcreate.objtype.devdata.specdata2") },
            5 => CreateType4::Lnk(v.bytes("opcreate.objtype.linkdata")),
            6 => CreateType4::Sock,
            7 => CreateType4::Fifo,
            other => panic!("ftype {other}"),
        };
        check(&v, &ArgOp::Create { objtype, objname: v.bytes("opcreate.objname"), createattrs: fattr(&v, "opcreate.createattrs") });
    }
}

#[test]
fn delegpurge_and_delegreturn() {
    let v = args("OP_DELEGPURGE", &[]);
    check(&v, &ArgOp::Delegpurge { clientid: v.u64("opdelegpurge.clientid") });
    let v = args("OP_DELEGRETURN", &[]);
    check(&v, &ArgOp::Delegreturn { stateid: sid(&v, "opdelegreturn.deleg_stateid") });
}

#[test]
fn getattr() {
    let v = args("OP_GETATTR", &[("opgetattr.attr_request.#", "3")]);
    check(&v, &ArgOp::Getattr(AttrRequest { words: v.words("opgetattr.attr_request") }));
}

#[test]
fn names() {
    let v = args("OP_LINK", &[]);
    check(&v, &ArgOp::Link { newname: v.bytes("oplink.newname") });
    let v = args("OP_LOOKUP", &[]);
    check(&v, &ArgOp::Lookup(v.bytes("oplookup.objname")));
    let v = args("OP_REMOVE", &[]);
    check(&v, &ArgOp::Remove { target: v.bytes("opremove.target") });
    let v = args("OP_SECINFO", &[]);
    check(&v, &ArgOp::Secinfo(v.bytes("opsecinfo.name")));
    let v = args("OP_RENAME", &[]);
    check(&v, &ArgOp::Rename { oldname: v.bytes("oprename.oldname"), newname: v.bytes("oprename.newname") });
    // A name whose length is not a multiple of four exercises the padding.
    let v = args("OP_LOOKUP", &[("oplookup.objname", "str:passwd")]);
    assert_eq!(v.string("oplookup.objname"), "passwd");
    check(&v, &ArgOp::Lookup(b"passwd".to_vec()));
}

/// A name no UTF-8 string spells: `caf`, Latin-1 e-acute, and 0xFF, which
/// UTF-8 never uses.
const NOT_UTF8: &[u8] = b"caf\xe9\xff";
/// [`NOT_UTF8`] as an oracle choice.
const NOT_UTF8_HEX: &str = "hex:636166e9ff";
/// A second such name, so that RENAME's two cannot be swapped unnoticed.
const ALSO_NOT_UTF8: &[u8] = b"\xff\xfe.txt";
const ALSO_NOT_UTF8_HEX: &str = "hex:fffe2e747874";

/// `component4` is an `opaque<>` under its typedefs (RFC 7530 sec. 2.1) and
/// a server may hold names that are not UTF-8 (sec. 12.8), so each operation
/// that carries a name must put such bytes on the wire exactly as the RFC's
/// XDR does. The operations are built from the literal bytes, not from the
/// reference's own value, so a name altered on the way in fails too.
#[test]
fn names_that_are_not_utf8_go_out_as_they_are() {
    let v = args("OP_LOOKUP", &[("oplookup.objname", NOT_UTF8_HEX)]);
    assert_eq!(v.bytes("oplookup.objname"), NOT_UTF8);
    check(&v, &ArgOp::Lookup(NOT_UTF8.to_vec()));

    let v = args("OP_LINK", &[("oplink.newname", NOT_UTF8_HEX)]);
    assert_eq!(v.bytes("oplink.newname"), NOT_UTF8);
    check(&v, &ArgOp::Link { newname: NOT_UTF8.to_vec() });

    let v = args("OP_REMOVE", &[("opremove.target", NOT_UTF8_HEX)]);
    assert_eq!(v.bytes("opremove.target"), NOT_UTF8);
    check(&v, &ArgOp::Remove { target: NOT_UTF8.to_vec() });

    let v = args("OP_SECINFO", &[("opsecinfo.name", NOT_UTF8_HEX)]);
    assert_eq!(v.bytes("opsecinfo.name"), NOT_UTF8);
    check(&v, &ArgOp::Secinfo(NOT_UTF8.to_vec()));

    let v = args("OP_RENAME", &[("oprename.oldname", NOT_UTF8_HEX), ("oprename.newname", ALSO_NOT_UTF8_HEX)]);
    assert_eq!((v.bytes("oprename.oldname"), v.bytes("oprename.newname")), (NOT_UTF8.to_vec(), ALSO_NOT_UTF8.to_vec()));
    check(&v, &ArgOp::Rename { oldname: NOT_UTF8.to_vec(), newname: ALSO_NOT_UTF8.to_vec() });

    // CREATE of a symbolic link: the name is a component4 and the target a
    // linktext4, which is opaque outright (sec. 12.4).
    let v = args("OP_CREATE", &[("opcreate.objtype.type", "NF4LNK"), ("opcreate.objtype.linkdata", ALSO_NOT_UTF8_HEX), ("opcreate.objname", NOT_UTF8_HEX)]);
    assert_eq!((v.u32("opcreate.objtype.type"), v.bytes("opcreate.objtype.linkdata"), v.bytes("opcreate.objname")), (5, ALSO_NOT_UTF8.to_vec(), NOT_UTF8.to_vec()));
    check(&v, &ArgOp::Create { objtype: CreateType4::Lnk(ALSO_NOT_UTF8.to_vec()), objname: NOT_UTF8.to_vec(), createattrs: fattr(&v, "opcreate.createattrs") });

    // The three OPEN claims that name the file.
    let open = |v: &Vector, claim: OpenClaim4| ArgOp::Open {
        seqid: v.u32("opopen.seqid"),
        share_access: v.u32("opopen.share_access"),
        share_deny: v.u32("opopen.share_deny"),
        owner: OpenOwner4 { clientid: v.u64("opopen.owner.clientid"), owner: v.bytes("opopen.owner.owner") },
        openhow: OpenFlag4::NoCreate,
        claim,
    };
    let v = args("OP_OPEN", &[("opopen.openhow.opentype", "OPEN4_NOCREATE"), ("opopen.claim.claim", "CLAIM_NULL"), ("opopen.claim.file", NOT_UTF8_HEX)]);
    assert_eq!((v.u32("opopen.openhow.opentype"), v.u32("opopen.claim.claim"), v.bytes("opopen.claim.file")), (0, 0, NOT_UTF8.to_vec()));
    check(&v, &open(&v, OpenClaim4::Null(NOT_UTF8.to_vec())));
    let v = args("OP_OPEN", &[("opopen.openhow.opentype", "OPEN4_NOCREATE"), ("opopen.claim.claim", "CLAIM_DELEGATE_CUR"), ("opopen.claim.delegate_cur_info.file", NOT_UTF8_HEX)]);
    assert_eq!((v.u32("opopen.openhow.opentype"), v.u32("opopen.claim.claim"), v.bytes("opopen.claim.delegate_cur_info.file")), (0, 2, NOT_UTF8.to_vec()));
    check(&v, &open(&v, OpenClaim4::DelegateCur { delegate_stateid: sid(&v, "opopen.claim.delegate_cur_info.delegate_stateid"), file: NOT_UTF8.to_vec() }));
    let v = args("OP_OPEN", &[("opopen.openhow.opentype", "OPEN4_NOCREATE"), ("opopen.claim.claim", "CLAIM_DELEGATE_PREV"), ("opopen.claim.file_delegate_prev", NOT_UTF8_HEX)]);
    assert_eq!((v.u32("opopen.openhow.opentype"), v.u32("opopen.claim.claim"), v.bytes("opopen.claim.file_delegate_prev")), (0, 3, NOT_UTF8.to_vec()));
    check(&v, &open(&v, OpenClaim4::DelegatePrev(NOT_UTF8.to_vec())));

    // An extended attribute's name is a component4 too (RFC 8276 sec. 8.1).
    let v = args("OP_GETXATTR", &[("opgetxattr.gxa_name", NOT_UTF8_HEX)]);
    assert_eq!(v.bytes("opgetxattr.gxa_name"), NOT_UTF8);
    check(&v, &ArgOp::Getxattr { name: NOT_UTF8.to_vec() });
    let v = args("OP_SETXATTR", &[("opsetxattr.sxa_option", "SETXATTR4_EITHER"), ("opsetxattr.sxa_key", NOT_UTF8_HEX)]);
    assert_eq!((v.u32("opsetxattr.sxa_option"), v.bytes("opsetxattr.sxa_key")), (0, NOT_UTF8.to_vec()));
    check(&v, &ArgOp::Setxattr { option: SetxattrOption4::Either, key: NOT_UTF8.to_vec(), value: v.bytes("opsetxattr.sxa_value") });
    let v = args("OP_REMOVEXATTR", &[("opremovexattr.rxa_name", NOT_UTF8_HEX)]);
    assert_eq!(v.bytes("opremovexattr.rxa_name"), NOT_UTF8);
    check(&v, &ArgOp::Removexattr { name: NOT_UTF8.to_vec() });
}

/// The builder takes a name as bytes or as text and holds what it was given.
#[test]
fn the_builder_keeps_a_name_that_is_not_utf8() {
    let ops = CompoundBuilder::new().lookup(NOT_UTF8).secinfo(NOT_UTF8).create(CreateType4::Lnk(ALSO_NOT_UTF8.to_vec()), NOT_UTF8, Fattr4::default()).remove(NOT_UTF8).rename(NOT_UTF8, ALSO_NOT_UTF8).link(NOT_UTF8).getxattr(NOT_UTF8).removexattr(NOT_UTF8).lookup("plain").build();
    let name = NOT_UTF8.to_vec();
    assert_eq!(
        ops,
        [
            ArgOp::Lookup(name.clone()),
            ArgOp::Secinfo(name.clone()),
            ArgOp::Create { objtype: CreateType4::Lnk(ALSO_NOT_UTF8.to_vec()), objname: name.clone(), createattrs: Fattr4::default() },
            ArgOp::Remove { target: name.clone() },
            ArgOp::Rename { oldname: name.clone(), newname: ALSO_NOT_UTF8.to_vec() },
            ArgOp::Link { newname: name.clone() },
            ArgOp::Getxattr { name: name.clone() },
            ArgOp::Removexattr { name },
            ArgOp::Lookup(b"plain".to_vec()),
        ]
    );
}

#[test]
fn lock_with_a_new_and_an_existing_owner() {
    for new_owner in ["TRUE", "FALSE"] {
        let v = args("OP_LOCK", &[("oplock.locker.new_lock_owner", new_owner)]);
        let locker = if v.bool("oplock.locker.new_lock_owner") {
            let p = "oplock.locker.open_owner";
            Locker4::NewLockOwner { open_seqid: v.u32(&format!("{p}.open_seqid")), open_stateid: sid(&v, &format!("{p}.open_stateid")), lock_seqid: v.u32(&format!("{p}.lock_seqid")), lock_owner: lock_owner(&v, &format!("{p}.lock_owner")) }
        } else {
            Locker4::ExistLockOwner { lock_stateid: sid(&v, "oplock.locker.lock_owner.lock_stateid"), lock_seqid: v.u32("oplock.locker.lock_owner.lock_seqid") }
        };
        check(&v, &ArgOp::Lock { locktype: LockType4::from_u32(v.u32("oplock.locktype")), reclaim: v.bool("oplock.reclaim"), offset: v.u64("oplock.offset"), length: v.u64("oplock.length"), locker });
    }
}

#[test]
fn lockt_and_locku() {
    let v = args("OP_LOCKT", &[]);
    check(&v, &ArgOp::Lockt { locktype: LockType4::from_u32(v.u32("oplockt.locktype")), offset: v.u64("oplockt.offset"), length: v.u64("oplockt.length"), owner: lock_owner(&v, "oplockt.owner") });
    let v = args("OP_LOCKU", &[]);
    check(&v, &ArgOp::Locku { locktype: LockType4::from_u32(v.u32("oplocku.locktype")), seqid: v.u32("oplocku.seqid"), lock_stateid: sid(&v, "oplocku.lock_stateid"), offset: v.u64("oplocku.offset"), length: v.u64("oplocku.length") });
}

#[test]
fn verify_and_nverify() {
    let mut keys = Vec::new();
    let v = args("OP_NVERIFY", &with_fattr("opnverify.obj_attributes", &[], &mut keys));
    check(&v, &ArgOp::Nverify { obj_attributes: fattr(&v, "opnverify.obj_attributes") });
    let mut keys = Vec::new();
    let v = args("OP_VERIFY", &with_fattr("opverify.obj_attributes", &[], &mut keys));
    check(&v, &ArgOp::Verify { obj_attributes: fattr(&v, "opverify.obj_attributes") });
}

fn open_claim(v: &Vector) -> OpenClaim4 {
    let p = "opopen.claim";
    match v.u32(&format!("{p}.claim")) {
        0 => OpenClaim4::Null(v.bytes(&format!("{p}.file"))),
        1 => OpenClaim4::Previous(OpenDelegationType4::from_u32(v.u32(&format!("{p}.delegate_type")))),
        2 => OpenClaim4::DelegateCur { delegate_stateid: sid(v, &format!("{p}.delegate_cur_info.delegate_stateid")), file: v.bytes(&format!("{p}.delegate_cur_info.file")) },
        3 => OpenClaim4::DelegatePrev(v.bytes(&format!("{p}.file_delegate_prev"))),
        4 => OpenClaim4::Fh,
        5 => OpenClaim4::DelegCurFh(sid(v, &format!("{p}.oc_delegate_stateid"))),
        6 => OpenClaim4::DelegPrevFh,
        other => panic!("claim {other}"),
    }
}

fn open_op(v: &Vector, openhow: OpenFlag4) -> ArgOp {
    ArgOp::Open { seqid: v.u32("opopen.seqid"), share_access: v.u32("opopen.share_access"), share_deny: v.u32("opopen.share_deny"), owner: OpenOwner4 { clientid: v.u64("opopen.owner.clientid"), owner: v.bytes("opopen.owner.owner") }, openhow, claim: open_claim(v) }
}

#[test]
fn open_with_every_claim() {
    for claim in ["CLAIM_NULL", "CLAIM_PREVIOUS", "CLAIM_DELEGATE_CUR", "CLAIM_DELEGATE_PREV", "CLAIM_FH", "CLAIM_DELEG_CUR_FH", "CLAIM_DELEG_PREV_FH"] {
        let v = args("OP_OPEN", &[("opopen.openhow.opentype", "OPEN4_NOCREATE"), ("opopen.claim.claim", claim)]);
        assert!(!v.bool("opopen.openhow.opentype"));
        check(&v, &open_op(&v, OpenFlag4::NoCreate));
    }
}

#[test]
fn open_with_every_create_mode() {
    for mode in ["UNCHECKED4", "GUARDED4", "EXCLUSIVE4", "EXCLUSIVE4_1"] {
        let attrs_at = match mode {
            "UNCHECKED4" | "GUARDED4" => Some("opopen.openhow.how.createattrs"),
            "EXCLUSIVE4_1" => Some("opopen.openhow.how.ch_createboth.cva_attrs"),
            _ => None,
        };
        let mut keys = Vec::new();
        let base = [("opopen.openhow.opentype", "OPEN4_CREATE"), ("opopen.openhow.how.mode", mode), ("opopen.claim.claim", "CLAIM_NULL")];
        let choices = match attrs_at {
            Some(p) => with_fattr(p, &base, &mut keys),
            None => base.to_vec(),
        };
        let v = args("OP_OPEN", &choices);
        assert!(v.bool("opopen.openhow.opentype"));
        let how = match v.u32("opopen.openhow.how.mode") {
            0 => CreateHow4::Unchecked(fattr(&v, "opopen.openhow.how.createattrs")),
            1 => CreateHow4::Guarded(fattr(&v, "opopen.openhow.how.createattrs")),
            2 => CreateHow4::Exclusive(v.fixed("opopen.openhow.how.createverf")),
            3 => CreateHow4::Exclusive41 { verifier: v.fixed("opopen.openhow.how.ch_createboth.cva_verf"), attrs: fattr(&v, "opopen.openhow.how.ch_createboth.cva_attrs") },
            other => panic!("createmode {other}"),
        };
        check(&v, &open_op(&v, OpenFlag4::Create(how)));
    }
}

#[test]
fn openattr_confirm_downgrade() {
    let v = args("OP_OPENATTR", &[]);
    check(&v, &ArgOp::Openattr { createdir: v.bool("opopenattr.createdir") });
    let v = args("OP_OPEN_CONFIRM", &[]);
    check(&v, &ArgOp::OpenConfirm { stateid: sid(&v, "opopen_confirm.open_stateid"), seqid: v.u32("opopen_confirm.seqid") });
    let v = args("OP_OPEN_DOWNGRADE", &[]);
    check(&v, &ArgOp::OpenDowngrade { stateid: sid(&v, "opopen_downgrade.open_stateid"), seqid: v.u32("opopen_downgrade.seqid"), share_access: v.u32("opopen_downgrade.share_access"), share_deny: v.u32("opopen_downgrade.share_deny") });
}

#[test]
fn putfh() {
    let v = args("OP_PUTFH", &[]);
    check(&v, &ArgOp::Putfh(v.bytes("opputfh.object")));
}

#[test]
fn read_and_write() {
    let v = args("OP_READ", &[]);
    check(&v, &ArgOp::Read { stateid: sid(&v, "opread.stateid"), offset: v.u64("opread.offset"), count: v.u32("opread.count") });
    let v = args("OP_WRITE", &[("opwrite.data", "str:hello")]);
    check(&v, &ArgOp::Write { stateid: sid(&v, "opwrite.stateid"), offset: v.u64("opwrite.offset"), stable: StableHow4::from_u32(v.u32("opwrite.stable")), data: v.bytes("opwrite.data") });
}

#[test]
fn readdir() {
    let v = args("OP_READDIR", &[]);
    check(&v, &ArgOp::Readdir { cookie: v.u64("opreaddir.cookie"), cookieverf: v.fixed("opreaddir.cookieverf"), dircount: v.u32("opreaddir.dircount"), maxcount: v.u32("opreaddir.maxcount"), attr_request: AttrRequest { words: v.words("opreaddir.attr_request") } });
}

#[test]
fn renew() {
    let v = args("OP_RENEW", &[]);
    check(&v, &ArgOp::Renew { clientid: v.u64("oprenew.clientid") });
}

#[test]
fn setattr() {
    let mut keys = Vec::new();
    let v = args("OP_SETATTR", &with_fattr("opsetattr.obj_attributes", &[], &mut keys));
    check(&v, &ArgOp::Setattr { stateid: sid(&v, "opsetattr.stateid"), obj_attributes: fattr(&v, "opsetattr.obj_attributes") });
}

#[test]
fn setclientid_and_confirm() {
    let v = args("OP_SETCLIENTID", &[]);
    check(
        &v,
        &ArgOp::Setclientid {
            client_verifier: v.fixed("opsetclientid.client.verifier"),
            client_id: v.bytes("opsetclientid.client.id"),
            cb_program: v.u32("opsetclientid.callback.cb_program"),
            cb_netid: v.string("opsetclientid.callback.cb_location.na_r_netid"),
            cb_addr: v.string("opsetclientid.callback.cb_location.na_r_addr"),
            callback_ident: v.u32("opsetclientid.callback_ident"),
        },
    );
    let v = args("OP_SETCLIENTID_CONFIRM", &[]);
    check(&v, &ArgOp::SetclientidConfirm { clientid: v.u64("opsetclientid_confirm.clientid"), verifier: v.fixed("opsetclientid_confirm.setclientid_confirm") });
}

#[test]
fn release_lockowner() {
    let v = args("OP_RELEASE_LOCKOWNER", &[]);
    check(&v, &ArgOp::ReleaseLockowner { lock_owner: lock_owner(&v, "oprelease_lockowner.lock_owner") });
}

// ---------------------------------------------------------------------------
// NFSv4.1
// ---------------------------------------------------------------------------

fn sec_parms(v: &Vector, path: &str) -> Vec<CallbackSecParms4> {
    (0..v.len(path))
        .map(|i| {
            let p = format!("{path}[{i}]");
            match v.u32(&format!("{p}.cb_secflavor")) {
                0 => CallbackSecParms4::AuthNone,
                1 => {
                    let c = format!("{p}.cbsp_sys_cred");
                    CallbackSecParms4::AuthSys(AuthSysParms { stamp: v.u32(&format!("{c}.stamp")), machinename: v.string(&format!("{c}.machinename")), uid: v.u32(&format!("{c}.uid")), gid: v.u32(&format!("{c}.gid")), gids: v.words(&format!("{c}.gids")) })
                },
                6 => {
                    let h = format!("{p}.cbsp_gss_handles");
                    CallbackSecParms4::RpcsecGss(GssCbHandles4 { service: v.u32(&format!("{h}.gcbp_service")), handle_from_server: v.bytes(&format!("{h}.gcbp_handle_from_server")), handle_from_client: v.bytes(&format!("{h}.gcbp_handle_from_client")) })
                },
                other => panic!("flavor {other}"),
            }
        })
        .collect()
}

/// Three callback credentials, one of each flavor the union defines.
const THREE_FLAVORS: [(&str, &str); 4] = [(".#", "3"), ("[0].cb_secflavor", "AUTH_NONE"), ("[1].cb_secflavor", "AUTH_SYS"), ("[2].cb_secflavor", "RPCSEC_GSS")];

fn flavors(prefix: &str) -> Vec<(String, &'static str)> {
    THREE_FLAVORS.iter().map(|(k, val)| (format!("{prefix}{k}"), *val)).collect()
}

#[test]
fn backchannel_ctl_with_every_credential_flavor() {
    let owned = flavors("opbackchannel_ctl.bca_sec_parms");
    let choices: Vec<(&str, &str)> = owned.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    let v = args("OP_BACKCHANNEL_CTL", &choices);
    check(&v, &ArgOp::BackchannelCtl { cb_program: v.u32("opbackchannel_ctl.bca_cb_program"), sec_parms: sec_parms(&v, "opbackchannel_ctl.bca_sec_parms") });
}

#[test]
fn bind_conn_to_session_in_every_direction() {
    for (name, dir) in [("CDFC4_FORE", ChannelDirFromClient4::Fore), ("CDFC4_BACK", ChannelDirFromClient4::Back), ("CDFC4_FORE_OR_BOTH", ChannelDirFromClient4::ForeOrBoth), ("CDFC4_BACK_OR_BOTH", ChannelDirFromClient4::BackOrBoth)] {
        let v = args("OP_BIND_CONN_TO_SESSION", &[("opbind_conn_to_session.bctsa_dir", name)]);
        assert_eq!(v.u32("opbind_conn_to_session.bctsa_dir"), dir.as_u32());
        check(&v, &ArgOp::BindConnToSession { sessionid: v.fixed("opbind_conn_to_session.bctsa_sessid"), dir, use_rdma: v.bool("opbind_conn_to_session.bctsa_use_conn_in_rdma_mode") });
    }
}

fn protect_ops(v: &Vector, path: &str) -> StateProtectOps4 {
    StateProtectOps4 { must_enforce: v.words(&format!("{path}.spo_must_enforce")), must_allow: v.words(&format!("{path}.spo_must_allow")) }
}

#[test]
fn exchange_id_with_every_state_protection() {
    for (how, impl_count) in [("SP4_NONE", "0"), ("SP4_MACH_CRED", "1"), ("SP4_SSV", "1")] {
        let v = args("OP_EXCHANGE_ID", &[("opexchange_id.eia_state_protect.spa_how", how), ("opexchange_id.eia_client_impl_id.#", impl_count)]);
        let p = "opexchange_id.eia_state_protect";
        let state_protect = match v.u32(&format!("{p}.spa_how")) {
            0 => StateProtect4A::None,
            1 => StateProtect4A::MachCred(protect_ops(&v, &format!("{p}.spa_mach_ops"))),
            2 => {
                let s = format!("{p}.spa_ssv_parms");
                let oids = |name: &str| (0..v.len(&format!("{s}.{name}"))).map(|i| v.bytes(&format!("{s}.{name}[{i}]"))).collect::<Vec<_>>();
                StateProtect4A::Ssv(SsvSpParms4 { ops: protect_ops(&v, &format!("{s}.ssp_ops")), hash_algs: oids("ssp_hash_algs"), encr_algs: oids("ssp_encr_algs"), window: v.u32(&format!("{s}.ssp_window")), num_gss_handles: v.u32(&format!("{s}.ssp_num_gss_handles")) })
            },
            other => panic!("state_protect_how4 {other}"),
        };
        let impl_id = (v.len("opexchange_id.eia_client_impl_id") == 1).then(|| {
            let i = "opexchange_id.eia_client_impl_id[0]";
            NfsImplId4 { domain: v.string(&format!("{i}.nii_domain")), name: v.string(&format!("{i}.nii_name")), date: time(&v, &format!("{i}.nii_date")) }
        });
        check(&v, &ArgOp::ExchangeId { client_verifier: v.fixed("opexchange_id.eia_clientowner.co_verifier"), client_ownerid: v.bytes("opexchange_id.eia_clientowner.co_ownerid"), flags: v.u32("opexchange_id.eia_flags"), state_protect, impl_id });
    }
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

#[test]
fn create_session() {
    // One channel with an RDMA depth and one without; every credential flavor.
    let mut owned = flavors("opcreate_session.csa_sec_parms");
    owned.push(("opcreate_session.csa_fore_chan_attrs.ca_rdma_ird.#".to_owned(), "0"));
    owned.push(("opcreate_session.csa_back_chan_attrs.ca_rdma_ird.#".to_owned(), "1"));
    let choices: Vec<(&str, &str)> = owned.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    let v = args("OP_CREATE_SESSION", &choices);
    let p = "opcreate_session";
    let fore_chan = channel(&v, &format!("{p}.csa_fore_chan_attrs"));
    let back_chan = channel(&v, &format!("{p}.csa_back_chan_attrs"));
    assert!(fore_chan.rdma_ird.is_none() && back_chan.rdma_ird.is_some());
    check(
        &v,
        &ArgOp::CreateSession { clientid: v.u64(&format!("{p}.csa_clientid")), sequence: v.u32(&format!("{p}.csa_sequence")), flags: v.u32(&format!("{p}.csa_flags")), fore_chan, back_chan, cb_program: v.u32(&format!("{p}.csa_cb_program")), sec_parms: sec_parms(&v, &format!("{p}.csa_sec_parms")) },
    );
}

#[test]
fn session_and_client_teardown() {
    let v = args("OP_DESTROY_SESSION", &[]);
    check(&v, &ArgOp::DestroySession { sessionid: v.fixed("opdestroy_session.dsa_sessionid") });
    let v = args("OP_DESTROY_CLIENTID", &[]);
    check(&v, &ArgOp::DestroyClientid { clientid: v.u64("opdestroy_clientid.dca_clientid") });
    let v = args("OP_RECLAIM_COMPLETE", &[]);
    check(&v, &ArgOp::ReclaimComplete { one_fs: v.bool("opreclaim_complete.rca_one_fs") });
}

#[test]
fn stateid_operations() {
    let v = args("OP_FREE_STATEID", &[]);
    check(&v, &ArgOp::FreeStateid { stateid: sid(&v, "opfree_stateid.fsa_stateid") });
    let v = args("OP_TEST_STATEID", &[("optest_stateid.ts_stateids.#", "3")]);
    let stateids = (0..v.len("optest_stateid.ts_stateids")).map(|i| sid(&v, &format!("optest_stateid.ts_stateids[{i}]"))).collect();
    check(&v, &ArgOp::TestStateid { stateids });
}

#[test]
fn get_dir_delegation() {
    let v = args("OP_GET_DIR_DELEGATION", &[]);
    let p = "opget_dir_delegation";
    check(
        &v,
        &ArgOp::GetDirDelegation {
            signal_deleg_avail: v.bool(&format!("{p}.gdda_signal_deleg_avail")),
            notification_types: v.words(&format!("{p}.gdda_notification_types")),
            child_attr_delay: time(&v, &format!("{p}.gdda_child_attr_delay")),
            dir_attr_delay: time(&v, &format!("{p}.gdda_dir_attr_delay")),
            child_attributes: v.words(&format!("{p}.gdda_child_attributes")),
            dir_attributes: v.words(&format!("{p}.gdda_dir_attributes")),
        },
    );
}

#[test]
fn device_operations() {
    let v = args("OP_GETDEVICEINFO", &[]);
    let p = "opgetdeviceinfo";
    check(&v, &ArgOp::Getdeviceinfo { deviceid: v.fixed(&format!("{p}.gdia_device_id")), layout_type: LayoutType4::from_u32(v.u32(&format!("{p}.gdia_layout_type"))), maxcount: v.u32(&format!("{p}.gdia_maxcount")), notify_types: v.words(&format!("{p}.gdia_notify_types")) });
    let v = args("OP_GETDEVICELIST", &[]);
    let p = "opgetdevicelist";
    check(&v, &ArgOp::Getdevicelist { layout_type: LayoutType4::from_u32(v.u32(&format!("{p}.gdla_layout_type"))), maxdevices: v.u32(&format!("{p}.gdla_maxdevices")), cookie: v.u64(&format!("{p}.gdla_cookie")), cookieverf: v.fixed(&format!("{p}.gdla_cookieverf")) });
}

fn layoutupdate(v: &Vector, path: &str) -> LayoutUpdate4 {
    LayoutUpdate4 { layout_type: LayoutType4::from_u32(v.u32(&format!("{path}.lou_type"))), body: v.bytes(&format!("{path}.lou_body")) }
}

#[test]
fn layoutcommit_with_and_without_its_optional_fields() {
    for (newoffset, newtime) in [("TRUE", "TRUE"), ("FALSE", "FALSE"), ("TRUE", "FALSE")] {
        let v = args("OP_LAYOUTCOMMIT", &[("oplayoutcommit.loca_last_write_offset.no_newoffset", newoffset), ("oplayoutcommit.loca_time_modify.nt_timechanged", newtime)]);
        let p = "oplayoutcommit";
        let last_write_offset = v.bool(&format!("{p}.loca_last_write_offset.no_newoffset")).then(|| v.u64(&format!("{p}.loca_last_write_offset.no_offset")));
        let time_modify = v.bool(&format!("{p}.loca_time_modify.nt_timechanged")).then(|| time(&v, &format!("{p}.loca_time_modify.nt_time")));
        check(
            &v,
            &ArgOp::Layoutcommit {
                offset: v.u64(&format!("{p}.loca_offset")),
                length: v.u64(&format!("{p}.loca_length")),
                reclaim: v.bool(&format!("{p}.loca_reclaim")),
                stateid: sid(&v, &format!("{p}.loca_stateid")),
                last_write_offset,
                time_modify,
                layoutupdate: layoutupdate(&v, &format!("{p}.loca_layoutupdate")),
            },
        );
    }
}

#[test]
fn layoutget() {
    let v = args("OP_LAYOUTGET", &[]);
    let p = "oplayoutget";
    check(
        &v,
        &ArgOp::Layoutget {
            signal_layout_avail: v.bool(&format!("{p}.loga_signal_layout_avail")),
            layout_type: LayoutType4::from_u32(v.u32(&format!("{p}.loga_layout_type"))),
            iomode: LayoutIoMode4::from_u32(v.u32(&format!("{p}.loga_iomode"))),
            offset: v.u64(&format!("{p}.loga_offset")),
            length: v.u64(&format!("{p}.loga_length")),
            minlength: v.u64(&format!("{p}.loga_minlength")),
            stateid: sid(&v, &format!("{p}.loga_stateid")),
            maxcount: v.u32(&format!("{p}.loga_maxcount")),
        },
    );
}

#[test]
fn layoutreturn_of_a_file_a_filesystem_and_everything() {
    for kind in ["LAYOUTRETURN4_FILE", "LAYOUTRETURN4_FSID", "LAYOUTRETURN4_ALL"] {
        let v = args("OP_LAYOUTRETURN", &[("oplayoutreturn.lora_layoutreturn.lr_returntype", kind)]);
        let p = "oplayoutreturn";
        let r = format!("{p}.lora_layoutreturn");
        let layoutreturn = match v.u32(&format!("{r}.lr_returntype")) {
            1 => LayoutReturn4::File(LayoutReturnFile4 { offset: v.u64(&format!("{r}.lr_layout.lrf_offset")), length: v.u64(&format!("{r}.lr_layout.lrf_length")), stateid: sid(&v, &format!("{r}.lr_layout.lrf_stateid")), body: v.bytes(&format!("{r}.lr_layout.lrf_body")) }),
            2 => LayoutReturn4::Fsid,
            3 => LayoutReturn4::All,
            other => panic!("layoutreturn_type4 {other}"),
        };
        check(&v, &ArgOp::Layoutreturn { reclaim: v.bool(&format!("{p}.lora_reclaim")), layout_type: LayoutType4::from_u32(v.u32(&format!("{p}.lora_layout_type"))), iomode: LayoutIoMode4::from_u32(v.u32(&format!("{p}.lora_iomode"))), layoutreturn });
    }
}

#[test]
fn secinfo_no_name() {
    for style in ["SECINFO_STYLE4_CURRENT_FH", "SECINFO_STYLE4_PARENT"] {
        let v = args("OP_SECINFO_NO_NAME", &[("opsecinfo_no_name", style)]);
        check(&v, &ArgOp::SecinfoNoName { style: v.u32("opsecinfo_no_name") });
    }
}

#[test]
fn sequence() {
    let v = args("OP_SEQUENCE", &[]);
    let p = "opsequence";
    check(&v, &ArgOp::Sequence { sessionid: v.fixed(&format!("{p}.sa_sessionid")), sequenceid: v.u32(&format!("{p}.sa_sequenceid")), slotid: v.u32(&format!("{p}.sa_slotid")), highest_slotid: v.u32(&format!("{p}.sa_highest_slotid")), cachethis: v.bool(&format!("{p}.sa_cachethis")) });
}

#[test]
fn set_ssv() {
    let v = args("OP_SET_SSV", &[]);
    check(&v, &ArgOp::SetSsv { ssv: v.bytes("opset_ssv.ssa_ssv"), digest: v.bytes("opset_ssv.ssa_digest") });
}

#[test]
fn want_delegation_with_every_claim() {
    for claim in ["CLAIM_FH", "CLAIM_DELEG_PREV_FH", "CLAIM_PREVIOUS"] {
        let v = args("OP_WANT_DELEGATION", &[("opwant_delegation.wda_claim.dc_claim", claim)]);
        let claim = match v.u32("opwant_delegation.wda_claim.dc_claim") {
            4 => DelegClaim4::Fh,
            6 => DelegClaim4::DelegPrevFh,
            1 => DelegClaim4::Previous(OpenDelegationType4::from_u32(v.u32("opwant_delegation.wda_claim.dc_delegate_type"))),
            other => panic!("claim {other}"),
        };
        check(&v, &ArgOp::WantDelegation { want: v.u32("opwant_delegation.wda_want"), claim });
    }
}

// ---------------------------------------------------------------------------
// NFSv4.2
// ---------------------------------------------------------------------------

#[test]
fn allocate_and_deallocate() {
    let v = args("OP_ALLOCATE", &[]);
    check(&v, &ArgOp::Allocate { stateid: sid(&v, "opallocate.aa_stateid"), offset: v.u64("opallocate.aa_offset"), length: v.u64("opallocate.aa_length") });
    let v = args("OP_DEALLOCATE", &[]);
    check(&v, &ArgOp::Deallocate { stateid: sid(&v, "opdeallocate.da_stateid"), offset: v.u64("opdeallocate.da_offset"), length: v.u64("opdeallocate.da_length") });
}

#[test]
fn copy_between_servers_named_every_way() {
    let v = args("OP_COPY", &[("opcopy.ca_source_server.#", "3"), ("opcopy.ca_source_server[0].nl_type", "NL4_NAME"), ("opcopy.ca_source_server[1].nl_type", "NL4_URL"), ("opcopy.ca_source_server[2].nl_type", "NL4_NETADDR")]);
    let p = "opcopy";
    let source_server = (0..v.len(&format!("{p}.ca_source_server"))).map(|i| netloc(&v, &format!("{p}.ca_source_server[{i}]"))).collect();
    check(
        &v,
        &ArgOp::Copy {
            src_stateid: sid(&v, &format!("{p}.ca_src_stateid")),
            dst_stateid: sid(&v, &format!("{p}.ca_dst_stateid")),
            src_offset: v.u64(&format!("{p}.ca_src_offset")),
            dst_offset: v.u64(&format!("{p}.ca_dst_offset")),
            count: v.u64(&format!("{p}.ca_count")),
            consecutive: v.bool(&format!("{p}.ca_consecutive")),
            synchronous: v.bool(&format!("{p}.ca_synchronous")),
            source_server,
        },
    );
    // Within one server: no source servers at all.
    let v = args("OP_COPY", &[("opcopy.ca_source_server.#", "0")]);
    assert_eq!(v.len("opcopy.ca_source_server"), 0);
    check(
        &v,
        &ArgOp::Copy {
            src_stateid: sid(&v, "opcopy.ca_src_stateid"),
            dst_stateid: sid(&v, "opcopy.ca_dst_stateid"),
            src_offset: v.u64("opcopy.ca_src_offset"),
            dst_offset: v.u64("opcopy.ca_dst_offset"),
            count: v.u64("opcopy.ca_count"),
            consecutive: v.bool("opcopy.ca_consecutive"),
            synchronous: v.bool("opcopy.ca_synchronous"),
            source_server: Vec::new(),
        },
    );
}

#[test]
fn copy_notify() {
    for kind in ["NL4_NAME", "NL4_URL", "NL4_NETADDR"] {
        // The RFC's union names this arm opoffload_notify.
        let v = args("OP_COPY_NOTIFY", &[("opoffload_notify.cna_destination_server.nl_type", kind)]);
        check(&v, &ArgOp::CopyNotify { src_stateid: sid(&v, "opoffload_notify.cna_src_stateid"), destination_server: netloc(&v, "opoffload_notify.cna_destination_server") });
    }
}

#[test]
fn io_advise() {
    let v = args("OP_IO_ADVISE", &[]);
    check(&v, &ArgOp::IoAdvise { stateid: sid(&v, "opio_advise.iaa_stateid"), offset: v.u64("opio_advise.iaa_offset"), count: v.u64("opio_advise.iaa_count"), hints: v.words("opio_advise.iaa_hints") });
}

#[test]
fn layouterror_and_layoutstats() {
    let v = args("OP_LAYOUTERROR", &[]);
    let p = "oplayouterror";
    let errors = (0..v.len(&format!("{p}.lea_errors")))
        .map(|i| {
            let e = format!("{p}.lea_errors[{i}]");
            DeviceError4 { deviceid: v.fixed(&format!("{e}.de_deviceid")), status: v.u32(&format!("{e}.de_status")), opnum: v.u32(&format!("{e}.de_opnum")) }
        })
        .collect();
    check(&v, &ArgOp::Layouterror { offset: v.u64(&format!("{p}.lea_offset")), length: v.u64(&format!("{p}.lea_length")), stateid: sid(&v, &format!("{p}.lea_stateid")), errors });

    let v = args("OP_LAYOUTSTATS", &[]);
    let p = "oplayoutstats";
    let io = |name: &str| IoInfo4 { count: v.u64(&format!("{p}.{name}.ii_count")), bytes: v.u64(&format!("{p}.{name}.ii_bytes")) };
    check(
        &v,
        &ArgOp::Layoutstats {
            offset: v.u64(&format!("{p}.lsa_offset")),
            length: v.u64(&format!("{p}.lsa_length")),
            stateid: sid(&v, &format!("{p}.lsa_stateid")),
            read: io("lsa_read"),
            write: io("lsa_write"),
            deviceid: v.fixed(&format!("{p}.lsa_deviceid")),
            layoutupdate: layoutupdate(&v, &format!("{p}.lsa_layoutupdate")),
        },
    );
}

#[test]
fn offload_cancel_and_status() {
    let v = args("OP_OFFLOAD_CANCEL", &[]);
    check(&v, &ArgOp::OffloadCancel { stateid: sid(&v, "opoffload_cancel.oca_stateid") });
    let v = args("OP_OFFLOAD_STATUS", &[]);
    check(&v, &ArgOp::OffloadStatus { stateid: sid(&v, "opoffload_status.osa_stateid") });
}

#[test]
fn read_plus_and_seek() {
    let v = args("OP_READ_PLUS", &[]);
    check(&v, &ArgOp::ReadPlus { stateid: sid(&v, "opread_plus.rpa_stateid"), offset: v.u64("opread_plus.rpa_offset"), count: v.u32("opread_plus.rpa_count") });
    for what in ["NFS4_CONTENT_DATA", "NFS4_CONTENT_HOLE"] {
        let v = args("OP_SEEK", &[("opseek.sa_what", what)]);
        check(&v, &ArgOp::Seek { stateid: sid(&v, "opseek.sa_stateid"), offset: v.u64("opseek.sa_offset"), what: DataContent4::from_u32(v.u32("opseek.sa_what")) });
    }
}

#[test]
fn write_same() {
    // A pattern whose length is not a multiple of four.
    let v = args("OP_WRITE_SAME", &[("opwrite_same.wsa_adb.adb_pattern", "hex:deadbeef01")]);
    let a = "opwrite_same.wsa_adb";
    let adb = AppDataBlock4 {
        offset: v.u64(&format!("{a}.adb_offset")),
        block_size: v.u64(&format!("{a}.adb_block_size")),
        block_count: v.u64(&format!("{a}.adb_block_count")),
        reloff_blocknum: v.u64(&format!("{a}.adb_reloff_blocknum")),
        block_num: v.u32(&format!("{a}.adb_block_num")),
        reloff_pattern: v.u64(&format!("{a}.adb_reloff_pattern")),
        pattern: v.bytes(&format!("{a}.adb_pattern")),
    };
    check(&v, &ArgOp::WriteSame { stateid: sid(&v, "opwrite_same.wsa_stateid"), stable: StableHow4::from_u32(v.u32("opwrite_same.wsa_stable")), adb });
}

#[test]
fn clone() {
    let v = args("OP_CLONE", &[]);
    check(&v, &ArgOp::Clone { src_stateid: sid(&v, "opclone.cl_src_stateid"), dst_stateid: sid(&v, "opclone.cl_dst_stateid"), src_offset: v.u64("opclone.cl_src_offset"), dst_offset: v.u64("opclone.cl_dst_offset"), count: v.u64("opclone.cl_count") });
}

// ---------------------------------------------------------------------------
// Extended attributes (RFC 8276)
// ---------------------------------------------------------------------------

#[test]
fn extended_attributes() {
    let v = args("OP_GETXATTR", &[]);
    check(&v, &ArgOp::Getxattr { name: v.bytes("opgetxattr.gxa_name") });
    for (name, option) in [("SETXATTR4_EITHER", SetxattrOption4::Either), ("SETXATTR4_CREATE", SetxattrOption4::Create), ("SETXATTR4_REPLACE", SetxattrOption4::Replace)] {
        let v = args("OP_SETXATTR", &[("opsetxattr.sxa_option", name)]);
        assert_eq!(v.u32("opsetxattr.sxa_option"), option.as_u32());
        check(&v, &ArgOp::Setxattr { option, key: v.bytes("opsetxattr.sxa_key"), value: v.bytes("opsetxattr.sxa_value") });
    }
    let v = args("OP_LISTXATTRS", &[]);
    check(&v, &ArgOp::Listxattrs { cookie: v.u64("oplistxattrs.lxa_cookie"), maxcount: v.u32("oplistxattrs.lxa_maxcount") });
    let v = args("OP_REMOVEXATTR", &[]);
    check(&v, &ArgOp::Removexattr { name: v.bytes("opremovexattr.rxa_name") });
}

// ---------------------------------------------------------------------------
// Layout weak cache consistency (RFC 9766)
// ---------------------------------------------------------------------------

#[test]
fn layout_wcc() {
    let v = args("OP_LAYOUT_WCC", &[("oplayout_wcc.lowa_type", "LAYOUT4_FLEX_FILES")]);
    check(&v, &ArgOp::LayoutWcc { stateid: sid(&v, "oplayout_wcc.lowa_stateid"), layout_type: LayoutType4::from_u32(v.u32("oplayout_wcc.lowa_type")), body: v.bytes("oplayout_wcc.lowa_body") });
}

// ---------------------------------------------------------------------------
// The whole table
// ---------------------------------------------------------------------------

/// Every operation number the RFCs define has a test above: the union's case
/// list and the set of operations this file names must be the same set.
#[test]
fn every_operation_of_the_rfc_union_is_covered() {
    let source = include_str!("conformance_args.rs");
    let mut missing = Vec::new();
    for op in spec().union_labels("nfs_argop4") {
        let name = spec().enum_name("nfs_opnum4", op).unwrap_or_else(|| panic!("opnum {op} has no name"));
        if !source.contains(&format!("\"{name}\"")) {
            missing.push(name);
        }
    }
    assert!(missing.is_empty(), "operations with no argument test: {missing:?}");
}

/// A whole COMPOUND: tag, minor version, and the operation array.
#[test]
fn compound_args() {
    let v = spec().generate("COMPOUND4args", &[("tag", "str:probe"), ("minorversion", "=2"), ("argarray.#", "3"), ("argarray[0].argop", "OP_PUTROOTFH"), ("argarray[1].argop", "OP_LOOKUP"), ("argarray[2].argop", "OP_GETFH")]);
    let args = nfs_v4::ops::CompoundArgs { tag: v.string("tag"), minorversion: v.u32("minorversion"), ops: vec![ArgOp::Putrootfh, ArgOp::Lookup(v.bytes("argarray[1].oplookup.objname")), ArgOp::Getfh] };
    assert_eq!(v.len("argarray"), 3);
    for i in 0..3 {
        let _ = v.u32(&format!("argarray[{i}].argop"));
    }
    let mut buf = Vec::new();
    assert_eq!(args.pack(&mut buf).unwrap(), buf.len());
    assert_eq!(args.packed_size(), buf.len());
    v.assert_encoding(&buf);
    v.finish();
}

/// Every status the RFCs define has a named variant that round-trips and
/// prints as the RFC spells it.
#[test]
fn every_status_code_has_a_name() {
    use nfs_v4::wire::Nfs4Status;
    let mut problems = Vec::new();
    for (name, value) in spec().enum_members("nfsstat4") {
        let status = Nfs4Status::from_u32(value as u32);
        if matches!(status, Nfs4Status::Unknown(_)) {
            problems.push(format!("{name} = {value} has no variant"));
            continue;
        }
        if status.as_u32() != value as u32 {
            problems.push(format!("{name}: as_u32() gives {}, not {value}", status.as_u32()));
        }
        if status.to_string() != name {
            problems.push(format!("{name}: prints as {status}"));
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

/// RPCSEC_GSSv3 inter-server copy privilege payloads (RFC 7862 sec. 4.9.1.1 /
/// RFC 7863) match the official XDR definition byte for byte.
#[test]
fn inter_server_copy_auth_priv_payloads_match_rfc7863() {
    use nfs_v4::wire_v42::{CopyConfirmAuthPriv, CopyFromAuthPriv, CopyToAuthPriv, Netloc4};
    use onc_xdr::Unpack;

    let netloc_from = |v: &crate::oracle::Vector, prefix: &str| match v.u32(&format!("{prefix}.nl_type")) {
        1 => Netloc4::Name(v.string(&format!("{prefix}.nl_name"))),
        2 => Netloc4::Url(v.string(&format!("{prefix}.nl_url"))),
        3 => Netloc4::Netaddr(nfs_v4::Netaddr4 { netid: v.string(&format!("{prefix}.nl_addr.na_r_netid")), addr: v.string(&format!("{prefix}.nl_addr.na_r_addr")) }),
        other => panic!("unexpected netloc type {other}"),
    };

    // copy_from_auth_priv
    let v = spec().generate("copy_from_auth_priv", &[("cfap_destination.nl_type", "NL4_NAME")]);
    let expected = CopyFromAuthPriv { shared_secret: v.bytes("cfap_shared_secret"), destination: netloc_from(&v, "cfap_destination"), username: v.string("cfap_username") };
    let mut buf = Vec::new();
    let _ = expected.pack(&mut buf).unwrap();
    v.assert_encoding(&buf);
    assert_eq!(CopyFromAuthPriv::unpack(&mut v.bytes.as_slice()).unwrap().0, expected);
    v.finish();

    // copy_to_auth_priv
    let v = spec().generate("copy_to_auth_priv", &[("ctap_source.#", "1"), ("ctap_source[0].nl_type", "NL4_NETADDR")]);
    assert_eq!(v.len("ctap_source"), 1);
    let expected = CopyToAuthPriv { shared_secret: v.bytes("ctap_shared_secret"), source: vec![netloc_from(&v, "ctap_source[0]")], username: v.string("ctap_username") };
    let mut buf = Vec::new();
    let _ = expected.pack(&mut buf).unwrap();
    v.assert_encoding(&buf);
    assert_eq!(CopyToAuthPriv::unpack(&mut v.bytes.as_slice()).unwrap().0, expected);
    v.finish();

    // copy_confirm_auth_priv
    let v = spec().generate("copy_confirm_auth_priv", &[]);
    let expected = CopyConfirmAuthPriv { shared_secret_mic: v.bytes("ccap_shared_secret_mic"), username: v.string("ccap_username") };
    let mut buf = Vec::new();
    let _ = expected.pack(&mut buf).unwrap();
    v.assert_encoding(&buf);
    assert_eq!(CopyConfirmAuthPriv::unpack(&mut v.bytes.as_slice()).unwrap().0, expected);
    v.finish();
}

/// Newly added RFC 7530 / 8881 / 7862 / 9754 wire constants agree with the
/// official XDR definitions.
#[test]
fn rfc_constants_match_xdr_specs() {
    use nfs_v4::attr::*;
    use nfs_v4::wire::*;
    use nfs_v4::wire_v41::*;

    let check = |name: &str, actual: u64| {
        let want = spec().constant(name) as u64;
        assert_eq!(actual, want, "constant {name}");
    };
    check("NFS4_FHSIZE", NFS4_FHSIZE as u64);
    check("NFS4_SESSIONID_SIZE", NFS4_SESSIONID_SIZE as u64);
    check("FH4_PERSISTENT", u64::from(FH4_PERSISTENT));
    check("FH4_VOLATILE_ANY", u64::from(FH4_VOLATILE_ANY));
    check("ACL4_SUPPORT_ALLOW_ACL", u64::from(ACL4_SUPPORT_ALLOW_ACL));
    check("ACL4_AUTO_INHERIT", u64::from(ACL4_AUTO_INHERIT));
    check("ACE4_READ_DATA", u64::from(ACE4_READ_DATA));
    check("ACE4_GENERIC_READ", u64::from(ACE4_GENERIC_READ));
    check("ACE4_GENERIC_WRITE", u64::from(ACE4_GENERIC_WRITE));
    check("ACE4_GENERIC_EXECUTE", u64::from(ACE4_GENERIC_EXECUTE));
    check("MODE4_SUID", u64::from(MODE4_SUID));
    check("MODE4_XOTH", u64::from(MODE4_XOTH));
    check("EXCHGID4_FLAG_MASK_PNFS", u64::from(EXCHGID4_FLAG_MASK_PNFS));
    check("EXCHGID4_FLAG_SUPP_FENCE_OPS", u64::from(EXCHGID4_FLAG_SUPP_FENCE_OPS));
    assert_eq!(EXCHGID4_FLAG_MASK_A & EXCHGID4_FLAG_CONFIRMED_R, 0);
    assert_eq!(EXCHGID4_FLAG_MASK_R & EXCHGID4_FLAG_UPD_CONFIRMED_REC_A, 0);
    check("STATUS4_FIXED", u64::from(STATUS4_FIXED));
    check("STATUS4_UPDATED", u64::from(STATUS4_UPDATED));
    check("FSLI4IF_VAR_SUB", u64::from(FSLI4IF_VAR_SUB));
    check("FSLI4TF_RDMA", u64::from(FSLI4TF_RDMA));
    check("TH4_READ_SIZE", u64::from(TH4_READ_SIZE));
    check("TH4_WRITE_IOSIZE", u64::from(TH4_WRITE_IOSIZE));
    check("FSCHARSET_CAP4_CONTAINS_NON_UTF8", u64::from(FSCHARSET_CAP4_CONTAINS_NON_UTF8));
    check("OPEN4_RESULT_NO_OPEN_STATEID", u64::from(OPEN4_RESULT_NO_OPEN_STATEID));
    check("OPEN_ARGS_SHARE_ACCESS_WANT_DELEG_TIMESTAMPS", u64::from(OPEN_ARGS_SHARE_ACCESS_WANT_DELEG_TIMESTAMPS));
    check("OPEN_ARGS_SHARE_ACCESS_WANT_OPEN_XOR_DELEGATION", u64::from(OPEN_ARGS_SHARE_ACCESS_WANT_OPEN_XOR_DELEGATION));
    check("OPEN_ARGS_OPEN_CLAIM_DELEG_PREV_FH", u64::from(OPEN_ARGS_OPEN_CLAIM_DELEG_PREV_FH));
    check("OPEN_ARGS_CREATE_MODE_EXCLUSIVE4_1", u64::from(OPEN_ARGS_CREATE_MODE_EXCLUSIVE4_1));
    check("ACCESS4_XAREAD", u64::from(ACCESS4_XAREAD));
    check("ACCESS4_XAWRITE", u64::from(ACCESS4_XAWRITE));
    check("ACCESS4_XALIST", u64::from(ACCESS4_XALIST));
}
