//! The NFSv4 specification, loaded into the XDR interpreter.
//!
//! The NFSv4 RFCs publish their wire formats as machine-readable XDR
//! (RFC 4506 sec. 6). The files under `tests/xdr/` are those definitions,
//! extracted verbatim; [`spec`] folds them into one specification that the
//! `xdr-oracle` interpreter can generate values from and decode strictly.
//! The conformance tests and the in-process server both go through it.

use std::sync::OnceLock;

pub use xdr_oracle::{Leaf, hex};
use xdr_oracle::{Spec, TypeDef};

/// A value generated from the NFSv4 specification.
pub type Vector = xdr_oracle::Vector<'static>;

// ---------------------------------------------------------------------------
// The loaded specification
// ---------------------------------------------------------------------------

/// RFC 5531 sec. 8.2 and Appendix A, and RFC 2203 sec. 5.1 for RPCSEC_GSS.
/// RFC 7863 takes the flavor numbers and `authsys_parms` from the system's
/// RPC headers instead of defining them.
const RPC_PRELUDE: &str = "
const AUTH_NONE = 0;
const AUTH_SYS = 1;
const RPCSEC_GSS = 6;
struct authsys_parms {
    unsigned int stamp;
    string machinename<255>;
    unsigned int uid;
    unsigned int gid;
    unsigned int gids<16>;
};
";

/// RFC 8275 sec. 5 names the attribute type in prose only.
const UMASK_GLUE: &str = "typedef mode_umask4 fattr4_mode_umask;";

/// The NFSv4.2 protocol with every published extension folded in.
pub fn spec() -> &'static Spec {
    static SPEC: OnceLock<Spec> = OnceLock::new();
    SPEC.get_or_init(|| {
        let mut s = Spec::default();
        s.load(RPC_PRELUDE);
        s.load(include_str!("../xdr/rfc7863-nfsv42.x"));

        // RFC 8276 (extended attributes). Its additions to the existing enums
        // and unions are given as comments, one of which contains a nested
        // comment that ends it early; that block is cut before parsing and the
        // additions are applied below.
        let xattr = include_str!("../xdr/rfc8276-xattr.x");
        let start = xattr.find("/* Following lines are to be added to enum nfsstat4 */").expect("RFC 8276 nfsstat4 marker");
        let end = xattr.find("struct GETXATTR4args").expect("RFC 8276 GETXATTR4args");
        s.load(&format!("{}{}", &xattr[..start], &xattr[end..]));
        s.add_enum_member("nfsstat4", "NFS4ERR_NOXATTR", 10095);
        s.add_enum_member("nfsstat4", "NFS4ERR_XATTR2BIG", 10096);
        for (op, num, args, res, arm) in [
            ("OP_GETXATTR", 72, "GETXATTR4args", "GETXATTR4res", "opgetxattr"),
            ("OP_SETXATTR", 73, "SETXATTR4args", "SETXATTR4res", "opsetxattr"),
            ("OP_LISTXATTRS", 74, "LISTXATTRS4args", "LISTXATTRS4res", "oplistxattrs"),
            ("OP_REMOVEXATTR", 75, "REMOVEXATTR4args", "REMOVEXATTR4res", "opremovexattr"),
        ] {
            s.add_enum_member("nfs_opnum4", op, num);
            s.add_union_case("nfs_argop4", op, args, arm);
            s.add_union_case("nfs_resop4", op, res, arm);
        }

        // RFC 8275 (umask).
        s.load(include_str!("../xdr/rfc8275-umask.x"));
        s.load(UMASK_GLUE);

        // RFC 9754 (OPEN XOR delegation, delegated timestamps). It redefines
        // open_delegation_type4 with two more members; sec. 5 gives them the
        // bodies of the read and write delegations.
        s.load(include_str!("../xdr/rfc9754-open-delegation.x"));
        s.add_union_case("open_delegation4", "OPEN_DELEGATE_READ_ATTRS_DELEG", "open_read_delegation4", "read");
        s.add_union_case("open_delegation4", "OPEN_DELEGATE_WRITE_ATTRS_DELEG", "open_write_delegation4", "write");

        // Layout types: flexible files, block, SCSI, objects. RFC 7863's
        // layouttype4 lists only the three that existed when it was written;
        // RFC 8435 sec. 13 and RFC 8154 sec. 5 register the other two.
        s.add_enum_member("layouttype4", "LAYOUT4_FLEX_FILES", 4);
        s.add_enum_member("layouttype4", "LAYOUT4_SCSI", 5);
        s.load(include_str!("../xdr/rfc8435-flexfiles.x"));
        s.load(include_str!("../xdr/rfc5663-block.x"));
        s.load(include_str!("../xdr/rfc8154-scsi.x"));
        s.load(include_str!("../xdr/rfc5664-objects.x"));

        // RFC 9766 (LAYOUT_WCC, operation 77). Operation 76 is unassigned.
        s.load(include_str!("../xdr/rfc9766-layout-wcc.x"));
        s.add_enum_member("nfs_opnum4", "OP_LAYOUT_WCC", 77);
        s.add_union_case("nfs_argop4", "OP_LAYOUT_WCC", "LAYOUT_WCC4args", "oplayout_wcc");
        s.add_union_case("nfs_resop4", "OP_LAYOUT_WCC", "LAYOUT_WCC4res", "oplayout_wcc");
        s
    })
}

// ---------------------------------------------------------------------------
// The interpreter's own tests
// ---------------------------------------------------------------------------

#[test]
fn every_named_type_resolves() {
    let missing = spec().unresolved_types();
    assert!(missing.is_empty(), "types referenced but never defined: {missing:?}");
}

#[test]
fn generated_values_decode_to_themselves() {
    let s = spec();
    // Every operation of the forward and callback programs, arguments and
    // results, in every arm the unions define.
    for (union, disc) in [("nfs_argop4", "argop"), ("nfs_resop4", "resop"), ("nfs_cb_argop4", "argop"), ("nfs_cb_resop4", "resop")] {
        let TypeDef::Union { cases, .. } = s.typedef(union) else { panic!("{union} is a union") };
        for (labels, _) in cases {
            let label = labels[0].to_string();
            let v = s.generate(union, &[(disc, &label)]);
            let back = s.decode(union, &v.bytes).unwrap_or_else(|e| panic!("{union} op {label}: {e}"));
            assert_eq!(back, v.value, "{union} op {label}");
        }
    }
}

#[test]
fn strict_decode_rejects_malformed_input() {
    let s = spec();
    // stateid4 is 16 bytes; one short, one long.
    assert!(s.decode("stateid4", &[0; 15]).is_err());
    assert!(s.decode("stateid4", &[0; 20]).is_err());
    // A bool that is neither 0 nor 1.
    assert!(s.decode("RECLAIM_COMPLETE4args", &2u32.to_be_bytes()).is_err());
    // An enum value the type does not list.
    assert!(s.decode("nfs_ftype4", &99u32.to_be_bytes()).is_err());
    // Non-zero padding after a 1-byte opaque.
    assert!(s.decode("nfs_fh4", &[0, 0, 0, 1, 0xAA, 0, 0, 1]).is_err());
    assert!(s.decode("nfs_fh4", &[0, 0, 0, 1, 0xAA, 0, 0, 0]).is_ok());
    // A length over the declared bound (NFS4_FHSIZE is 128).
    let mut long = 129u32.to_be_bytes().to_vec();
    long.resize(4 + 132, 0);
    assert!(s.decode("nfs_fh4", &long).is_err());
}

#[test]
fn known_encodings_match_by_hand() {
    let s = spec();
    // PUTFH of a 3-byte handle: opcode 22, length 3, bytes, one pad byte.
    let v = s.generate("nfs_argop4", &[("argop", "OP_PUTFH"), ("opputfh.object", "hex:aabbcc")]);
    assert_eq!(v.bytes, [0, 0, 0, 22, 0, 0, 0, 3, 0xaa, 0xbb, 0xcc, 0]);
    // SEQUENCE arguments are 16 + 4 * 4 bytes after the opcode.
    let v = s.generate("nfs_argop4", &[("argop", "OP_SEQUENCE")]);
    assert_eq!(v.bytes.len(), 4 + 16 + 16);
    assert_eq!(&v.bytes[..4], &53u32.to_be_bytes());
    // The extensions are merged in.
    assert_eq!(s.constant("OP_REMOVEXATTR"), 75);
    assert_eq!(s.constant("NFS4ERR_XATTR2BIG"), 10096);
    assert_eq!(s.constant("FATTR4_OPEN_ARGUMENTS"), 86);
    assert_eq!(s.constant("OPEN_DELEGATE_WRITE_ATTRS_DELEG"), 5);
}

#[test]
fn vector_accessors_read_every_leaf_shape() {
    let s = spec();
    // READDIR's reply has the shapes the accessors exist for: a fixed opaque,
    // a self-referential optional chain, counted arrays, strings and a bool.
    let v = s.generate("nfs_resop4", &[("resop", "OP_READDIR"), ("opreaddir.status", "NFS4_OK")]);
    assert_eq!(v.u32("resop"), 26);
    assert_eq!(v.u32("opreaddir.status"), 0);
    let _: [u8; 8] = v.fixed("opreaddir.resok4.cookieverf");
    let mut entry = "opreaddir.resok4.reply.entries".to_owned();
    let mut seen = 0;
    while v.present(&entry) {
        assert_ne!(v.u64(&format!("{entry}.cookie")), 0);
        assert!(!v.string(&format!("{entry}.name")).is_empty());
        assert!(v.words(&format!("{entry}.attrs.attrmask")).is_empty());
        assert!(v.bytes(&format!("{entry}.attrs.attr_vals")).is_empty());
        entry.push_str(".nextentry");
        seen += 1;
    }
    assert_eq!(seen, 2, "the optional chain is bounded at two entries");
    let _ = v.bool("opreaddir.resok4.reply.eof");
    v.finish();
    v.assert_encoding(&v.bytes);
    assert!(!hex(&v.bytes).is_empty());

    // skip() covers a subtree, and a signed field reads back as written.
    let t = s.generate("nfstime4", &[("seconds", "=5")]);
    assert_eq!(t.i64("seconds"), 5);
    t.skip("nseconds");
    t.finish();
    assert_eq!(s.generate("bitmap4", &[(".#", "3")]).len(""), 3);
}
