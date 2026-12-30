//! RFC 1094's XDR, loaded into the XDR interpreter.
//!
//! `tests/xdr/rfc1094-nfsv2.x` holds the NFS definitions of RFC 1094,
//! transcribed into the XDR language of RFC 4506; its header lists every way
//! it differs from the RFC's text. [`spec`] loads them into the `xdr-oracle`
//! interpreter, which can then generate a valid encoding of any type the RFC
//! names and decode one strictly. The conformance tests go through it.

use std::sync::OnceLock;

use xdr_oracle::{Procedure, Spec};

/// A value generated from the NFSv2 specification.
pub type Vector = xdr_oracle::Vector<'static>;

/// RFC 1094 uses `nfscookie` (sec. 2.2.17) and `nfsdata` (sec. 2.2.7 and
/// 2.2.9) and defines neither. Sec. 3.5 says what each is: `COOKIESIZE` is
/// "the size in bytes of the opaque 'cookie' passed by READDIR", and
/// `MAXDATA` "the maximum number of bytes of data in a READ or WRITE
/// request". Both are sized by constants of the RFC's, so they are loaded
/// after it.
const UNDEFINED_BY_THE_RFC: &str = "
typedef opaque nfscookie[COOKIESIZE];
typedef opaque nfsdata<MAXDATA>;
";

/// The NFS version 2 protocol.
pub fn spec() -> &'static Spec {
    static SPEC: OnceLock<Spec> = OnceLock::new();
    SPEC.get_or_init(|| {
        let mut s = Spec::default();
        s.load(include_str!("../xdr/rfc1094-nfsv2.x"));
        s.load(UNDEFINED_BY_THE_RFC);
        s
    })
}

/// The procedure table's entry for `name`.
pub fn procedure(name: &str) -> &'static Procedure {
    spec().procedures().iter().find(|p| p.name == name).unwrap_or_else(|| panic!("{name} is not in the procedure table"))
}

/// A valid argument of procedure `name`: a value of the type the procedure
/// table gives it, with `choices` steering its fields.
pub fn arguments(name: &str, choices: &[(&str, &str)]) -> Vector {
    spec().generate(&procedure(name).arg, choices)
}

/// A valid result of procedure `name`, likewise.
pub fn result(name: &str, choices: &[(&str, &str)]) -> Vector {
    spec().generate(&procedure(name).res, choices)
}

#[test]
fn every_named_type_resolves() {
    let missing = spec().unresolved_types();
    assert!(missing.is_empty(), "types referenced but never defined: {missing:?}");
}

/// The procedure table of RFC 1094 sec. 2.2: 18 procedures of program 100003
/// version 2, each with the argument and result types the RFC gives it.
#[test]
fn the_procedure_table_is_the_rfcs() {
    let table = [
        ("NULL", "void", "void"),
        ("GETATTR", "fhandle", "attrstat"),
        ("SETATTR", "sattrargs", "attrstat"),
        ("ROOT", "void", "void"),
        ("LOOKUP", "diropargs", "diropres"),
        ("READLINK", "fhandle", "readlinkres"),
        ("READ", "readargs", "readres"),
        ("WRITECACHE", "void", "void"),
        ("WRITE", "writeargs", "attrstat"),
        ("CREATE", "createargs", "diropres"),
        ("REMOVE", "diropargs", "stat"),
        ("RENAME", "renameargs", "stat"),
        ("LINK", "linkargs", "stat"),
        ("SYMLINK", "symlinkargs", "stat"),
        ("MKDIR", "createargs", "diropres"),
        ("RMDIR", "diropargs", "stat"),
        ("READDIR", "readdirargs", "readdirres"),
        ("STATFS", "fhandle", "statfsres"),
    ];
    let procs = spec().procedures();
    assert_eq!(procs.len(), 18);
    for (number, (p, (stem, arg, res))) in procs.iter().zip(table).enumerate() {
        assert_eq!((p.program, p.version, p.number), (100_003, 2, number as u32), "{}", p.name);
        assert_eq!(p.name, format!("NFSPROC_{stem}"));
        assert_eq!((p.arg.as_str(), p.res.as_str()), (arg, res), "{}", p.name);
        for ty in [&p.arg, &p.res] {
            assert!(ty == "void" || spec().has_type(ty), "{}: {ty} is not defined", p.name);
        }
    }
}

/// Whatever the interpreter generates, it decodes back to the same value:
/// every procedure's arguments, and its results on success and on failure.
#[test]
fn generated_values_decode_to_themselves() {
    let s = spec();
    for p in s.procedures() {
        if p.arg != "void" {
            let v = s.generate(&p.arg, &[]);
            assert_eq!(s.decode(&p.arg, &v.bytes).unwrap_or_else(|e| panic!("{}: {e}", p.arg)), v.value, "{}", p.arg);
        }
        if p.res != "void" {
            // A result that is a bare `stat` has no field to name: its path
            // is the empty one.
            let status = if p.res == "stat" { "" } else { "status" };
            for value in ["NFS_OK", "NFSERR_IO"] {
                let v = s.generate(&p.res, &[(status, value)]);
                assert_eq!(s.decode(&p.res, &v.bytes).unwrap_or_else(|e| panic!("{} {value}: {e}", p.res)), v.value, "{} {value}", p.res);
            }
        }
    }
}

#[test]
fn strict_decode_rejects_malformed_input() {
    let s = spec();
    // A file handle is FHSIZE bytes: one word short, one word long.
    assert!(s.decode("fhandle", &[0; 28]).is_err());
    assert!(s.decode("fhandle", &[0; 36]).is_err());
    assert!(s.decode("fhandle", &[0; 32]).is_ok());
    // A status and a file type the enumerations do not list.
    assert!(s.decode("stat", &3u32.to_be_bytes()).is_err());
    assert!(s.decode("ftype", &6u32.to_be_bytes()).is_err());
    // A name at MAXNAMLEN, a path at MAXPATHLEN and data at MAXDATA are
    // valid; one byte more is not.
    for (ty, bound) in [("filename", 255usize), ("path", 1024), ("nfsdata", 8192)] {
        for (len, valid) in [(bound, true), (bound + 1, false)] {
            let mut counted = (len as u32).to_be_bytes().to_vec();
            counted.resize(4 + len.next_multiple_of(4), 0);
            assert_eq!(s.decode(ty, &counted).is_ok(), valid, "{ty} of {len} bytes");
        }
    }
    // Non-zero padding after a 1-byte name.
    assert!(s.decode("filename", &[0, 0, 0, 1, b'a', 0, 0, 1]).is_err());
    assert!(s.decode("filename", &[0, 0, 0, 1, b'a', 0, 0, 0]).is_ok());
    // The failure arm of every result is void: a word after the status is
    // one word too many.
    assert!(s.decode("attrstat", &[0, 0, 0, 70]).is_ok());
    assert!(s.decode("attrstat", &[0, 0, 0, 70, 0, 0, 0, 0]).is_err());
    // Inside the anonymous structure of `readdirres`: an entry marker and an
    // `eof` that are neither 0 nor 1.
    assert!(s.decode("readdirres", &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).is_ok());
    assert!(s.decode("readdirres", &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]).is_err());
    assert!(s.decode("readdirres", &[0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 1]).is_err());
}

#[test]
fn known_encodings_match_by_hand() {
    let s = spec();
    // LOOKUP of "ab": the 32 bytes of the handle with no length before them,
    // then the name, counted and padded.
    let handle: Vec<u8> = (0u8..32).collect();
    let v = s.generate("diropargs", &[("dir", &format!("hex:{}", xdr_oracle::hex(&handle))), ("name", "str:ab")]);
    assert_eq!(v.bytes, [handle.as_slice(), &[0, 0, 0, 2, b'a', b'b', 0, 0]].concat());
    // READDIR: the cookie is four opaque bytes, sent as they are.
    let v = s.generate("readdirargs", &[("cookie", "hex:01020304"), ("count", "=4096")]);
    assert_eq!(v.bytes[32..], [1, 2, 3, 4, 0, 0, 0x10, 0]);
    // A failed LOOKUP is the status alone.
    let v = s.generate("diropres", &[("status", "NFSERR_STALE")]);
    assert_eq!(v.bytes, 70u32.to_be_bytes());
    // fattr is 17 words; a successful LOOKUP is a status, a handle and one.
    assert_eq!(s.generate("attrstat", &[]).bytes.len(), 4 + 68);
    assert_eq!(s.generate("diropres", &[]).bytes.len(), 4 + 32 + 68);
    // The fields of an anonymous structure are under its arm's name, in the
    // order the RFC writes them (sec. 2.2.18).
    let v = s.generate("statfsres", &[("info.tsize", "=1"), ("info.bsize", "=2"), ("info.blocks", "=3"), ("info.bfree", "=4"), ("info.bavail", "=5")]);
    assert_eq!(v.bytes, [0u32, 1, 2, 3, 4, 5].map(u32::to_be_bytes).concat());
    // An empty last page of a directory: NFS_OK, no entry, eof.
    let v = s.generate("readdirres", &[("readdirok.entries.?", "0"), ("readdirok.eof", "TRUE")]);
    assert_eq!(v.bytes, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    // READ: attributes, then the data counted and padded.
    let v = s.generate("readres", &[("readok.data", "hex:aabbcc")]);
    assert_eq!(v.bytes.len(), 4 + 68 + 8);
    assert_eq!(v.bytes[72..], [0, 0, 0, 3, 0xaa, 0xbb, 0xcc, 0]);
    assert_eq!(s.constant("NFSERR_WFLUSH"), 99);
    assert_eq!(s.constant("MAXDATA"), 8192);
}
