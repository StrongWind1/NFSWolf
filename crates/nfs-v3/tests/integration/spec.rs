//! RFC 1813's XDR, loaded into the XDR interpreter.
//!
//! `tests/xdr/rfc1813-nfsv3.x` holds the definitions as the RFC prints them.
//! [`spec`] loads them into the `xdr-oracle` interpreter, which can then
//! generate a valid encoding of any type the RFC names and decode one
//! strictly. The conformance tests and the in-process server both go through
//! it.

use std::sync::OnceLock;

use xdr_oracle::Spec;

/// A value generated from the NFSv3 specification.
pub type Vector = xdr_oracle::Vector<'static>;

/// RFC 1813 sec. 2.4 gives the sizes as prose, not as XDR constants.
const SIZES: &str = "
const NFS3_FHSIZE = 64;
const NFS3_COOKIEVERFSIZE = 8;
const NFS3_CREATEVERFSIZE = 8;
const NFS3_WRITEVERFSIZE = 8;
";

/// RFC 1813 sec. 3.3.19 defines `struct FSINFOargs`; the procedure table of
/// sec. 3 and every other argument structure use the `3` (`FSINFO3args`).
const FSINFO_ARGS: &str = "typedef FSINFOargs FSINFO3args;";

/// The NFS version 3 protocol.
pub fn spec() -> &'static Spec {
    static SPEC: OnceLock<Spec> = OnceLock::new();
    SPEC.get_or_init(|| {
        let mut s = Spec::default();
        s.load(SIZES);
        s.load(include_str!("../xdr/rfc1813-nfsv3.x"));
        s.load(FSINFO_ARGS);
        s
    })
}

#[test]
fn every_named_type_resolves() {
    let missing = spec().unresolved_types();
    assert!(missing.is_empty(), "types referenced but never defined: {missing:?}");
}

/// The procedure table of RFC 1813 sec. 3: 22 procedures of program 100003
/// version 3, each with the argument and result types the RFC gives it.
#[test]
fn the_procedure_table_is_the_rfcs() {
    let procs = spec().procedures();
    assert_eq!(procs.len(), 22);
    for (number, p) in procs.iter().enumerate() {
        assert_eq!((p.program, p.version, p.number), (100_003, 3, number as u32), "{}", p.name);
        let stem = p.name.strip_prefix("NFSPROC3_").expect("an NFSPROC3_ name");
        if stem == "NULL" {
            assert_eq!((p.arg.as_str(), p.res.as_str()), ("void", "void"));
        } else {
            assert_eq!(p.arg, format!("{stem}3args"));
            assert_eq!(p.res, format!("{stem}3res"));
            assert!(spec().has_type(&p.arg) && spec().has_type(&p.res), "{}", p.name);
        }
    }
}

/// Whatever the interpreter generates, it decodes back to the same value:
/// every procedure's arguments, and its results on success and on failure.
#[test]
fn generated_values_decode_to_themselves() {
    let s = spec();
    for p in s.procedures().iter().filter(|p| p.arg != "void") {
        let v = s.generate(&p.arg, &[]);
        assert_eq!(s.decode(&p.arg, &v.bytes).unwrap_or_else(|e| panic!("{}: {e}", p.arg)), v.value, "{}", p.arg);
        for status in ["NFS3_OK", "NFS3ERR_IO"] {
            let v = s.generate(&p.res, &[("status", status)]);
            assert_eq!(s.decode(&p.res, &v.bytes).unwrap_or_else(|e| panic!("{} {status}: {e}", p.res)), v.value, "{} {status}", p.res);
        }
    }
}

#[test]
fn strict_decode_rejects_malformed_input() {
    let s = spec();
    // A verifier is 8 bytes; one word short, one word long.
    assert!(s.decode("writeverf3", &[0; 4]).is_err());
    assert!(s.decode("writeverf3", &[0; 12]).is_err());
    // A bool that is neither 0 nor 1.
    assert!(s.decode("post_op_fh3", &2u32.to_be_bytes()).is_err());
    // An enum value the type does not list.
    assert!(s.decode("ftype3", &8u32.to_be_bytes()).is_err());
    assert!(s.decode("nfsstat3", &3u32.to_be_bytes()).is_err());
    // Non-zero padding after a 1-byte handle.
    assert!(s.decode("nfs_fh3", &[0, 0, 0, 1, 0xAA, 0, 0, 1]).is_err());
    assert!(s.decode("nfs_fh3", &[0, 0, 0, 1, 0xAA, 0, 0, 0]).is_ok());
    // A handle over NFS3_FHSIZE.
    let mut long = 65u32.to_be_bytes().to_vec();
    long.resize(4 + 68, 0);
    assert!(s.decode("nfs_fh3", &long).is_err());
}

#[test]
fn known_encodings_match_by_hand() {
    let s = spec();
    // GETATTR of a 3-byte handle: length 3, the bytes, one byte of padding.
    let v = s.generate("GETATTR3args", &[("object.data", "hex:aabbcc")]);
    assert_eq!(v.bytes, [0, 0, 0, 3, 0xaa, 0xbb, 0xcc, 0]);
    // A failed GETATTR is the status alone.
    let v = s.generate("GETATTR3res", &[("status", "NFS3ERR_STALE")]);
    assert_eq!(v.bytes, 70u32.to_be_bytes());
    // fattr3 is 84 bytes, after the status.
    assert_eq!(s.generate("GETATTR3res", &[]).bytes.len(), 4 + 84);
    assert_eq!(s.constant("ACCESS3_EXECUTE"), 0x20);
    assert_eq!(s.constant("NFS3ERR_JUKEBOX"), 10008);
}
