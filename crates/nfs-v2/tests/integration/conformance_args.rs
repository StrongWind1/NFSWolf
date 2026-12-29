//! Every procedure's arguments, encoded by the crate and checked against the
//! RFC XDR.
//!
//! Each test asks the interpreter for a valid argument of the type the
//! procedure table gives the procedure, builds the crate's structure from the
//! generated field values, and requires the crate's bytes to equal the
//! reference's. The crate then decodes the reference's bytes and encodes them
//! again, which must give the same bytes: the half a server needs. `finish()`
//! fails if any field the RFC defines was never read, so an argument the
//! crate has no way to express cannot pass.

use nfs_v2::wire::{DirOpArgs, MAXDATA, MAXNAMLEN, MAXPATHLEN, Nfs2FileHandle, ReadArgs, ReaddirArgs, SATTR_UNCHANGED, WriteArgs, createargs, linkargs, renameargs, sattrargs, symlinkargs};
use onc_xdr::{Pack, Unpack, Void};
use xdr_oracle::hex;

use crate::fields::{cookie, decode, dirop, fh, sattr};
use crate::spec::{Vector, arguments, procedure, spec};

/// The crate's encoding of `args` must be exactly `v`, the crate must decode
/// `v` to something it encodes the same way, and every field must be read.
fn check<T: Pack + Unpack>(v: &Vector, args: &T) {
    let mut buf = Vec::new();
    let written = args.pack(&mut buf).expect("pack");
    assert_eq!(written, buf.len(), "{}: pack() returned a count that is not what it wrote", v.type_name);
    assert_eq!(args.packed_size(), buf.len(), "{}: packed_size() disagrees with pack()", v.type_name);
    v.assert_encoding(&buf);
    let _: T = decode(v);
    v.finish();
}

/// Names that need each amount of padding, an empty one, one that is not
/// ASCII, and the longest the RFC allows (`MAXNAMLEN`, sec. 3.5).
fn names() -> Vec<String> {
    vec![String::new(), "a".to_owned(), "ab".to_owned(), "abc".to_owned(), "abcd".to_owned(), "caf\u{e9}".to_owned(), "n".repeat(MAXNAMLEN)]
}

/// GETATTR, READLINK and STATFS take a file handle and nothing else: 32
/// bytes, with no length before them (sec. 2.3.3).
fn handle_alone(name: &str) {
    let v = arguments(name, &[]);
    assert_eq!(v.type_name, "fhandle");
    assert_eq!(v.bytes.len(), 32);
    check(&v, &fh(&v, ""));
}

/// LOOKUP, REMOVE and RMDIR take a `diropargs` (sec. 2.3.10).
fn name_in_a_directory(procedure_name: &str) {
    let v = arguments(procedure_name, &[]);
    assert_eq!(v.type_name, "diropargs");
    check(&v, &dirop(&v, ""));
    for name in names() {
        let v = arguments(procedure_name, &[("name", &format!("str:{name}"))]);
        let args = dirop(&v, "");
        assert_eq!(args.name, name.as_bytes());
        check(&v, &args);
    }
    // A name is bytes (sec. 2.3.7): one that is not UTF-8 is sent as it is.
    let v = arguments(procedure_name, &[("name", "hex:636166e9ff")]);
    let args = dirop(&v, "");
    assert_eq!(args.name, b"caf\xe9\xff");
    check(&v, &args);
}

/// CREATE and MKDIR take a `createargs` (sec. 2.2.10 and 2.2.15).
fn creating(procedure_name: &str) {
    let v = arguments(procedure_name, &[]);
    assert_eq!(v.type_name, "createargs");
    check(&v, &createargs { args: dirop(&v, "where"), attrs: sattr(&v, "attributes") });
}

/// NULL, ROOT and WRITECACHE take nothing and return nothing (sec. 2.2.1,
/// 2.2.4 and 2.2.8): void, which is no bytes at all.
#[test]
fn null_root_and_writecache() {
    for name in ["NFSPROC_NULL", "NFSPROC_ROOT", "NFSPROC_WRITECACHE"] {
        let p = procedure(name);
        assert_eq!((p.arg.as_str(), p.res.as_str()), ("void", "void"), "{name}");
    }
    let mut buf = Vec::new();
    assert_eq!(Void.pack(&mut buf).expect("pack"), 0);
    assert!(buf.is_empty());
    let (Void, used) = Void::unpack(&mut buf.as_slice()).expect("unpack");
    assert_eq!(used, 0);
}

#[test]
fn getattr() {
    handle_alone("NFSPROC_GETATTR");
}

#[test]
fn setattr() {
    let v = arguments("NFSPROC_SETATTR", &[]);
    check(&v, &sattrargs { fh: fh(&v, "file"), attrs: sattr(&v, "attributes") });
    // A field of -1 is one the server leaves alone (sec. 2.2.3 and 2.3.6):
    // all ones, in every field at once.
    let fields = ["attributes.mode", "attributes.uid", "attributes.gid", "attributes.size", "attributes.atime.seconds", "attributes.atime.useconds", "attributes.mtime.seconds", "attributes.mtime.useconds"];
    let v = arguments("NFSPROC_SETATTR", &fields.map(|f| (f, "=0xffffffff")));
    let attrs = sattr(&v, "attributes");
    assert_eq!([attrs.mode, attrs.uid, attrs.gid, attrs.size, attrs.atime.seconds, attrs.atime.useconds, attrs.mtime.seconds, attrs.mtime.useconds], [SATTR_UNCHANGED; 8]);
    check(&v, &sattrargs { fh: fh(&v, "file"), attrs });
}

#[test]
fn lookup() {
    name_in_a_directory("NFSPROC_LOOKUP");
}

#[test]
fn readlink() {
    handle_alone("NFSPROC_READLINK");
}

#[test]
fn read() {
    let v = arguments("NFSPROC_READ", &[]);
    check(&v, &ReadArgs { file: fh(&v, "file"), offset: v.u32("offset"), count: v.u32("count"), totalcount: v.u32("totalcount") });
}

#[test]
fn write() {
    // No data, five bytes of it (so that the opaque is padded), and the most
    // the RFC allows (`MAXDATA`, sec. 3.5).
    for len in [0, 5, MAXDATA] {
        let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let v = arguments("NFSPROC_WRITE", &[("data", &format!("hex:{}", hex(&data)))]);
        let args = WriteArgs { file: fh(&v, "file"), beginoffset: v.u32("beginoffset"), offset: v.u32("offset"), totalcount: v.u32("totalcount"), data: v.bytes("data") };
        assert_eq!(args.data, data);
        check(&v, &args);
    }
}

#[test]
fn create() {
    creating("NFSPROC_CREATE");
}

#[test]
fn remove() {
    name_in_a_directory("NFSPROC_REMOVE");
}

#[test]
fn rename() {
    let v = arguments("NFSPROC_RENAME", &[]);
    check(&v, &renameargs { from: dirop(&v, "from"), to: dirop(&v, "to") });
    // Two names of different lengths, so that neither can stand in for the
    // other.
    let v = arguments("NFSPROC_RENAME", &[("from.name", "str:a"), ("to.name", "str:abcdef")]);
    check(&v, &renameargs { from: dirop(&v, "from"), to: dirop(&v, "to") });
}

#[test]
fn link() {
    let v = arguments("NFSPROC_LINK", &[]);
    check(&v, &linkargs { fh: fh(&v, "from"), to: dirop(&v, "to") });
}

#[test]
fn symlink() {
    // The default target is two bytes, so it is padded; then an empty one
    // and the longest the RFC allows (`MAXPATHLEN`, sec. 3.5).
    let v = arguments("NFSPROC_SYMLINK", &[]);
    check(&v, &symlinkargs { from: dirop(&v, "from"), target: v.bytes("to"), attrs: sattr(&v, "attributes") });
    for target in [String::new(), "t".repeat(MAXPATHLEN)] {
        let v = arguments("NFSPROC_SYMLINK", &[("to", &format!("str:{target}"))]);
        let args = symlinkargs { from: dirop(&v, "from"), target: v.bytes("to"), attrs: sattr(&v, "attributes") };
        assert_eq!(args.target, target.as_bytes());
        check(&v, &args);
    }
    // A target is a `path`, which the server stores without reading it
    // (sec. 2.3.8): bytes that are not UTF-8 go out as they are.
    let v = arguments("NFSPROC_SYMLINK", &[("to", "hex:2f746d702fe9ff")]);
    let args = symlinkargs { from: dirop(&v, "from"), target: v.bytes("to"), attrs: sattr(&v, "attributes") };
    assert_eq!(args.target, b"/tmp/\xe9\xff");
    check(&v, &args);
}

#[test]
fn mkdir() {
    creating("NFSPROC_MKDIR");
}

#[test]
fn rmdir() {
    name_in_a_directory("NFSPROC_RMDIR");
}

#[test]
fn readdir() {
    let v = arguments("NFSPROC_READDIR", &[]);
    check(&v, &ReaddirArgs { dir: fh(&v, "dir"), cookie: cookie(&v, "cookie"), count: v.u32("count") });
    // "The special cookie zero (all bits zero)" starts at the beginning of
    // the directory (sec. 2.2.17).
    let v = arguments("NFSPROC_READDIR", &[("cookie", "hex:00000000")]);
    let args = ReaddirArgs { dir: fh(&v, "dir"), cookie: cookie(&v, "cookie"), count: v.u32("count") };
    assert_eq!(args.cookie, 0);
    check(&v, &args);
}

#[test]
fn statfs() {
    handle_alone("NFSPROC_STATFS");
}

/// The crate encodes what it is given, so that a caller can send a request
/// the RFC does not allow and see what a server makes of it. A name over
/// `MAXNAMLEN` and data over `MAXDATA` are two: the crate encodes them, and
/// the strict reference refuses to decode them.
#[test]
fn a_name_and_data_over_the_rfcs_sizes_are_encoded_as_given() {
    let handle = Nfs2FileHandle([0xAB; 32]);
    let args = DirOpArgs { dir: handle, name: vec![b'n'; MAXNAMLEN + 1] };
    let mut buf = Vec::new();
    args.pack(&mut buf).expect("pack");
    assert_eq!(buf.len(), 32 + 4 + 256);
    assert!(spec().decode("diropargs", &buf).is_err());

    let args = WriteArgs { file: handle, beginoffset: 0, offset: 0, totalcount: 0, data: vec![0; MAXDATA + 1] };
    let mut buf = Vec::new();
    args.pack(&mut buf).expect("pack");
    assert_eq!(buf.len(), 32 + 12 + 4 + 8196);
    assert!(spec().decode("writeargs", &buf).is_err());
}
