//! The MOUNT protocol's XDR, both versions, loaded into the XDR interpreter.
//!
//! `tests/xdr/rfc1813-mount3.x` is RFC 1813 Appendix I as printed, and
//! `tests/xdr/rfc1094-mount1.x` is RFC 1094 Appendix A transcribed into the
//! XDR language of RFC 4506. The two versions give the same names to
//! different types, so each is its own specification.

use std::sync::OnceLock;

use xdr_oracle::Spec;

/// A value generated from one of the two specifications.
pub type Vector = xdr_oracle::Vector<'static>;

/// RFC 1813 sec. 5.2.1 writes the success case of `mountres3` as `MNT_OK`;
/// the `mountstat3` enumeration of sec. 5.1.5 names that value `MNT3_OK`.
const MNT_OK: &str = "const MNT_OK = 0;";

/// MOUNT version 3 (RFC 1813 Appendix I).
pub fn v3() -> &'static Spec {
    static SPEC: OnceLock<Spec> = OnceLock::new();
    SPEC.get_or_init(|| {
        let mut s = Spec::default();
        s.load(MNT_OK);
        s.load(include_str!("../xdr/rfc1813-mount3.x"));
        s
    })
}

/// MOUNT version 1 (RFC 1094 Appendix A).
pub fn v1() -> &'static Spec {
    static SPEC: OnceLock<Spec> = OnceLock::new();
    SPEC.get_or_init(|| {
        let mut s = Spec::default();
        s.load(include_str!("../xdr/rfc1094-mount1.x"));
        s
    })
}

/// The specification of MOUNT version `version`.
pub fn of(version: u32) -> &'static Spec {
    match version {
        1 => v1(),
        3 => v3(),
        other => panic!("MOUNT version {other} is in neither RFC"),
    }
}

#[test]
fn every_named_type_resolves() {
    for s in [v1(), v3()] {
        let missing = s.unresolved_types();
        assert!(missing.is_empty(), "types referenced but never defined: {missing:?}");
    }
}

/// Both versions have the same six procedures at the same numbers.
#[test]
fn the_procedure_tables_are_the_rfcs() {
    let names = ["NULL", "MNT", "DUMP", "UMNT", "UMNTALL", "EXPORT"];
    for (s, version, prefix) in [(v1(), 1, "MOUNTPROC_"), (v3(), 3, "MOUNTPROC3_")] {
        let procs = s.procedures();
        assert_eq!(procs.len(), 6);
        for (number, p) in procs.iter().enumerate() {
            assert_eq!((p.program, p.version, p.number), (100_005, version, number as u32), "{}", p.name);
            assert_eq!(p.name, format!("{prefix}{}", names[number]));
            for ty in [&p.arg, &p.res] {
                assert!(ty == "void" || s.has_type(ty), "{}: {ty} is not defined", p.name);
            }
        }
    }
}

#[test]
fn generated_values_decode_to_themselves() {
    for s in [v1(), v3()] {
        for p in s.procedures() {
            for ty in [&p.arg, &p.res] {
                if ty != "void" {
                    let v = s.generate(ty, &[]);
                    assert_eq!(s.decode(ty, &v.bytes).unwrap_or_else(|e| panic!("{ty}: {e}")), v.value, "{ty}");
                }
            }
        }
    }
}

#[test]
fn strict_decode_rejects_malformed_input() {
    // A path over MNTPATHLEN, a name over MNTNAMLEN, a handle over FHSIZE3.
    for (ty, bound) in [("dirpath", 1024usize), ("name", 255), ("fhandle3", 64)] {
        let padded = (bound + 1).next_multiple_of(4);
        let mut long = ((bound + 1) as u32).to_be_bytes().to_vec();
        long.resize(4 + padded, 0);
        assert!(v3().decode(ty, &long).is_err(), "{ty} over its bound");
    }
    // A status the enumeration does not list.
    assert!(v3().decode("mountres3", &30u32.to_be_bytes()).is_err());
    // A version 1 handle is 32 bytes exactly.
    let mut short = vec![0u8; 4 + 28];
    assert!(v1().decode("fhstatus", &short).is_err());
    short.resize(4 + 32, 0);
    assert!(v1().decode("fhstatus", &short).is_ok());
}
