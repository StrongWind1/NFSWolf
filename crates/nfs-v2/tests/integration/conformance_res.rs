//! Every procedure's results, generated from the RFC XDR and decoded by the
//! crate.
//!
//! Each test asks the interpreter for a valid result of the type the
//! procedure table gives the procedure, on success and with every failure
//! status the RFC lists, decodes it with the crate, and compares what came
//! out with the generated value one RFC field at a time. `finish()` then
//! fails if any field the RFC defines was never compared, so a field the
//! crate drops or misplaces cannot pass. The crate's encoding of what it
//! decoded must also be the reference's bytes.

use std::io::Cursor;

use nfs_v2::wire::{AttrStatRes, DirOpRes, FType, MAXDATA, MAXNAMLEN, MAXPATHLEN, Nfs2Stat, ReadRes, StatFsRes, readdirres, readlinkres};
use onc_xdr::{Pack, Unpack};
use xdr_oracle::hex;

use crate::fields::{at, cookie, decode, fattr_eq, fh_eq, wire_u32};
use crate::spec::{Vector, procedure, result, spec};

/// Both values of a bool.
const BOTH: [&str; 2] = ["TRUE", "FALSE"];

/// A successful result of `procedure_name`, with `choices` steering its
/// fields, as the crate decodes it.
fn good<T: Pack + Unpack>(procedure_name: &str, choices: &[(&str, &str)], status_of: impl Fn(&T) -> Nfs2Stat) -> (Vector, T) {
    let v = result(procedure_name, choices);
    let res: T = decode(&v);
    assert_eq!(v.u32("status"), 0, "{procedure_name}: the default result is a success");
    assert_eq!(status_of(&res), Nfs2Stat::Ok, "{procedure_name}: NFS_OK decoded as a failure");
    (v, res)
}

/// Every failed result of `procedure_name`: one for each status of RFC 1094
/// sec. 2.3.1 but `NFS_OK`. The failure arm of every result is void, so each
/// is the status and nothing after it.
fn fails<T: Pack + Unpack>(procedure_name: &str, status_of: impl Fn(&T) -> Nfs2Stat) {
    let failures: Vec<(String, i64)> = spec().enum_members("stat").into_iter().filter(|&(_, value)| value != 0).collect();
    assert_eq!(failures.len(), 17);
    for (name, value) in failures {
        let v = result(procedure_name, &[("status", &name)]);
        let res: T = decode(&v);
        let status = status_of(&res);
        assert_eq!(i64::from(v.u32("status")), value, "{procedure_name}: {name}");
        assert_eq!(wire_u32(&status), v.u32("status"), "{procedure_name}: {name} decoded as {status}");
        assert_eq!(status.to_string(), name, "{procedure_name}: status name");
        assert_eq!(v.bytes.len(), 4, "{procedure_name}: {name} is followed by nothing");
        v.finish();
    }
    // A status the RFC does not list still selects the void arm: the server
    // has answered, and what it said is kept.
    let v = result(procedure_name, &[("status", "=10001")]);
    let (res, used) = T::unpack(&mut Cursor::new(&v.bytes)).expect("unpack");
    assert_eq!((used, status_of(&res)), (4, Nfs2Stat::Unknown(10_001)), "{procedure_name}");
    let mut again = Vec::new();
    res.pack(&mut again).expect("pack");
    assert_eq!(again, v.bytes, "{procedure_name}: an unlisted status is encoded as it came");
}

/// `attrstat` (sec. 2.3.9): the result of GETATTR, SETATTR and WRITE.
fn attrstat(procedure_name: &str) {
    assert_eq!(procedure(procedure_name).res, "attrstat");
    let (v, res) = good::<AttrStatRes>(procedure_name, &[], |r| r.status);
    fattr_eq(&v, "attributes", &res.attrs);
    v.finish();
    // Every file type the RFC lists arrives as itself.
    for (name, value) in spec().enum_members("ftype") {
        let (v, res) = good::<AttrStatRes>(procedure_name, &[("attributes.type", &name)], |r| r.status);
        assert_eq!(i64::from(wire_u32(&res.attrs.ftype)), value, "{name}");
        assert!(!matches!(res.attrs.ftype, FType::Unknown(_)), "{name} has no variant");
        fattr_eq(&v, "attributes", &res.attrs);
        v.finish();
    }
    fails::<AttrStatRes>(procedure_name, |r| r.status);
}

/// `diropres` (sec. 2.3.11): the result of LOOKUP, CREATE and MKDIR.
fn diropres(procedure_name: &str) {
    assert_eq!(procedure(procedure_name).res, "diropres");
    let (v, res) = good::<DirOpRes>(procedure_name, &[], |r| r.status);
    fh_eq(&v, "diropok.file", &res.handle);
    fattr_eq(&v, "diropok.attributes", &res.attrs);
    v.finish();
    fails::<DirOpRes>(procedure_name, |r| r.status);
}

/// REMOVE, RENAME, LINK, SYMLINK and RMDIR answer with a `stat` and nothing
/// else (sec. 2.2.11 to 2.2.14 and 2.2.16): every status of sec. 2.3.1,
/// `NFS_OK` among them, is one word.
fn status_alone(procedure_name: &str) {
    assert_eq!(procedure(procedure_name).res, "stat");
    let members = spec().enum_members("stat");
    assert_eq!(members.len(), 18);
    for (name, value) in members {
        // The result is the enumeration itself, so its path is the empty one.
        let v = result(procedure_name, &[("", &name)]);
        let status: Nfs2Stat = decode(&v);
        assert_eq!(i64::from(v.u32("")), value, "{procedure_name}: {name}");
        assert_eq!(wire_u32(&status), v.u32(""), "{procedure_name}: {name} decoded as {status}");
        assert_eq!(status.to_string(), name, "{procedure_name}: status name");
        assert_eq!(v.bytes.len(), 4);
        v.finish();
    }
}

#[test]
fn getattr() {
    attrstat("NFSPROC_GETATTR");
}

#[test]
fn setattr() {
    attrstat("NFSPROC_SETATTR");
}

#[test]
fn lookup() {
    diropres("NFSPROC_LOOKUP");
}

#[test]
fn readlink() {
    // The default target is four bytes; then an empty one, ones that need
    // each amount of padding, and the longest the RFC allows (`MAXPATHLEN`,
    // sec. 3.5).
    let (v, res) = good::<readlinkres>("NFSPROC_READLINK", &[], |r| r.status);
    assert_eq!(res.data, v.string("data"));
    v.finish();
    for target in [String::new(), "/".to_owned(), "/a".to_owned(), "/ab".to_owned(), "../caf\u{e9}".to_owned(), "t".repeat(MAXPATHLEN)] {
        let (v, res) = good::<readlinkres>("NFSPROC_READLINK", &[("data", &format!("str:{target}"))], |r| r.status);
        assert_eq!(res.data, target);
        assert_eq!(res.data, v.string("data"));
        v.finish();
    }
    fails::<readlinkres>("NFSPROC_READLINK", |r| r.status);
}

#[test]
fn read() {
    // No data (a read at the end of the file), seven bytes of it (so that
    // the opaque is padded), and the most the RFC allows (`MAXDATA`,
    // sec. 3.5).
    for len in [0, 7, MAXDATA] {
        let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let (v, res) = good::<ReadRes>("NFSPROC_READ", &[("readok.data", &format!("hex:{}", hex(&data)))], |r| r.status);
        fattr_eq(&v, "readok.attributes", &res.attrs);
        assert_eq!(res.data, data);
        assert_eq!(res.data, v.bytes("readok.data"));
        v.finish();
    }
    fails::<ReadRes>("NFSPROC_READ", |r| r.status);
}

#[test]
fn write() {
    attrstat("NFSPROC_WRITE");
}

#[test]
fn create() {
    diropres("NFSPROC_CREATE");
}

#[test]
fn remove() {
    status_alone("NFSPROC_REMOVE");
}

#[test]
fn rename() {
    status_alone("NFSPROC_RENAME");
}

#[test]
fn link() {
    status_alone("NFSPROC_LINK");
}

#[test]
fn symlink() {
    status_alone("NFSPROC_SYMLINK");
}

#[test]
fn mkdir() {
    diropres("NFSPROC_MKDIR");
}

#[test]
fn rmdir() {
    status_alone("NFSPROC_RMDIR");
}

/// Compare the entries the crate decoded with the reference's chain, and
/// return how many there were. `entry *entries` is a chain of optionals
/// (sec. 2.2.17); the crate reads it as a list.
fn entries_eq(v: &Vector, res: &readdirres) -> usize {
    let mut path = "readdirok.entries".to_owned();
    let mut entries = res.entries.iter();
    let mut count = 0;
    while v.present(&path) {
        let entry = entries.next().expect("an entry the reference sent");
        assert_eq!(entry.fileid, v.u32(&at(&path, "fileid")), "{path}.fileid");
        assert_eq!(entry.name, v.string(&at(&path, "name")), "{path}.name");
        assert_eq!(entry.cookie, cookie(v, &at(&path, "cookie")), "{path}.cookie");
        path.push_str(".nextentry");
        count += 1;
    }
    assert!(entries.next().is_none(), "an entry the reference did not send");
    count
}

#[test]
fn readdir() {
    for eof in BOTH {
        // Two entries, the second with the longest name the RFC allows
        // (`MAXNAMLEN`, sec. 3.5) and the first with one that is padded.
        let longest = format!("str:{}", "n".repeat(MAXNAMLEN));
        let (v, res) = good::<readdirres>("NFSPROC_READDIR", &[("readdirok.entries.name", "str:a"), ("readdirok.entries.nextentry.name", &longest), ("readdirok.eof", eof)], |r| r.status);
        assert_eq!(entries_eq(&v, &res), 2);
        assert_eq!(res.eof, v.bool("readdirok.eof"));
        assert_eq!(res.eof, eof == "TRUE");
        v.finish();
        // One entry.
        let (v, res) = good::<readdirres>("NFSPROC_READDIR", &[("readdirok.entries.nextentry.?", "0"), ("readdirok.eof", eof)], |r| r.status);
        assert_eq!(entries_eq(&v, &res), 1);
        assert_eq!(res.eof, v.bool("readdirok.eof"));
        v.finish();
        // No entry at all: an empty page.
        let (v, res) = good::<readdirres>("NFSPROC_READDIR", &[("readdirok.entries.?", "0"), ("readdirok.eof", eof)], |r| r.status);
        assert_eq!(entries_eq(&v, &res), 0);
        assert!(res.entries.is_empty());
        assert_eq!(res.eof, v.bool("readdirok.eof"));
        assert_eq!(v.bytes.len(), 12);
        v.finish();
    }
    fails::<readdirres>("NFSPROC_READDIR", |r| r.status);
}

#[test]
fn statfs() {
    let (v, res) = good::<StatFsRes>("NFSPROC_STATFS", &[], |r| r.status);
    assert_eq!(res.tsize, v.u32("info.tsize"));
    assert_eq!(res.bsize, v.u32("info.bsize"));
    assert_eq!(res.blocks, v.u32("info.blocks"));
    assert_eq!(res.bfree, v.u32("info.bfree"));
    assert_eq!(res.bavail, v.u32("info.bavail"));
    v.finish();
    fails::<StatFsRes>("NFSPROC_STATFS", |r| r.status);
}

/// What this suite cannot show to be right. A `filename` and a `path` are
/// strings of bytes on the wire (sec. 2.3.7 and 2.3.8), and a server sends
/// whatever bytes its file system holds. The crate keeps both as `String`
/// and decodes them with `onc_xdr::unpack_string`, which replaces bytes that
/// are not UTF-8: such a name is not the name the server sent, and it does
/// not encode back to it. Every other test here uses names that are UTF-8.
#[test]
fn a_name_that_is_not_utf8_is_replaced_not_kept() {
    // "caf" and 0xE9: an e-acute in Latin-1, and not UTF-8.
    let v = result("NFSPROC_READDIR", &[("readdirok.entries.name", "hex:636166e9"), ("readdirok.entries.nextentry.?", "0")]);
    let (res, used) = readdirres::unpack(&mut Cursor::new(&v.bytes)).expect("unpack");
    assert_eq!(used, v.bytes.len());
    assert_eq!(res.entries[0].name, "caf\u{fffd}");
    assert_ne!(res.entries[0].name.as_bytes(), v.bytes("readdirok.entries.name"));
    let mut again = Vec::new();
    res.pack(&mut again).expect("pack");
    assert_ne!(again, v.bytes);

    let v = result("NFSPROC_READLINK", &[("data", "hex:2f746d702fe9ff")]);
    let (res, used) = readlinkres::unpack(&mut Cursor::new(&v.bytes)).expect("unpack");
    assert_eq!(used, v.bytes.len());
    assert_eq!(res.data, "/tmp/\u{fffd}\u{fffd}");
    assert_ne!(res.data.as_bytes(), v.bytes("data"));
}

// ---------------------------------------------------------------------------
// Enumerations, constants and the procedure table
// ---------------------------------------------------------------------------

/// Every status of RFC 1094 sec. 2.3.1 decodes to its own variant, prints
/// the RFC's name, and goes out as the RFC's number.
#[test]
fn every_status_has_its_variant() {
    let members = spec().enum_members("stat");
    assert_eq!(members.len(), 18);
    for (name, value) in members {
        let (status, _) = Nfs2Stat::unpack(&mut Cursor::new((value as u32).to_be_bytes())).expect("unpack");
        assert_eq!(status.to_string(), name);
        assert!(!matches!(status, Nfs2Stat::Unknown(_)), "{name} has no variant");
        assert_eq!(status, Nfs2Stat::from_u32(value as u32), "{name}");
        assert_eq!(i64::from(wire_u32(&status)), value, "{name}");
    }
    // A status the RFC does not list is kept, not refused: a server that
    // sends one has still answered.
    let (status, _) = Nfs2Stat::unpack(&mut Cursor::new(3u32.to_be_bytes())).expect("unpack");
    assert_eq!(status, Nfs2Stat::Unknown(3));
    assert_eq!(wire_u32(&status), 3);
    assert!(spec().decode("stat", &3u32.to_be_bytes()).is_err());
}

/// Every file type of RFC 1094 sec. 2.3.2 has its variant and its number.
#[test]
fn every_file_type_has_its_variant() {
    let members = spec().enum_members("ftype");
    assert_eq!(members.len(), 6);
    let variants = [("NFNON", FType::NonFile), ("NFREG", FType::Regular), ("NFDIR", FType::Directory), ("NFBLK", FType::Block), ("NFCHR", FType::Character), ("NFLNK", FType::Symlink)];
    for ((name, value), (variant_name, variant)) in members.into_iter().zip(variants) {
        assert_eq!(name, variant_name);
        assert_eq!(i64::from(wire_u32(&variant)), value, "{name}");
        assert_eq!(FType::from_u32(value as u32), variant, "{name}");
    }
    // The crate names three more, which `wire::FType` documents as Linux's:
    // 6, 7 and 8. None is in the RFC's enumeration, where a socket is
    // `NFNON` with the socket bits in its mode (sec. 2.3.5), so the strict
    // reference refuses them. A number neither knows is kept as it came.
    for (value, extension) in [(6u32, FType::Socket), (7, FType::Bad), (8, FType::Fifo), (9, FType::Unknown(9))] {
        let (decoded, _) = FType::unpack(&mut Cursor::new(value.to_be_bytes())).expect("unpack");
        assert_eq!(decoded, extension);
        assert_eq!(wire_u32(&decoded), value);
        assert!(spec().decode("ftype", &value.to_be_bytes()).is_err());
    }
}

/// The sizes of RFC 1094 sec. 3.5.
#[test]
fn constants_have_the_rfcs_values() {
    use nfs_v2::wire::{COOKIESIZE, FHSIZE};
    for (name, value) in [("MAXDATA", MAXDATA), ("MAXPATHLEN", MAXPATHLEN), ("MAXNAMLEN", MAXNAMLEN), ("COOKIESIZE", COOKIESIZE), ("FHSIZE", FHSIZE)] {
        assert_eq!(value as i128, spec().constant(name), "{name}");
    }
}

/// The crate's procedure numbers are the table's, name for name.
#[test]
fn procedure_numbers_are_the_tables() {
    /// Each constant of `wire::proc` beside its own name.
    macro_rules! named {
        ($($name:ident),* $(,)?) => { [$((stringify!($name), nfs_v2::wire::proc::$name)),*] };
    }
    let numbers = named![
        NFSPROC_NULL,
        NFSPROC_GETATTR,
        NFSPROC_SETATTR,
        NFSPROC_ROOT,
        NFSPROC_LOOKUP,
        NFSPROC_READLINK,
        NFSPROC_READ,
        NFSPROC_WRITECACHE,
        NFSPROC_WRITE,
        NFSPROC_CREATE,
        NFSPROC_REMOVE,
        NFSPROC_RENAME,
        NFSPROC_LINK,
        NFSPROC_SYMLINK,
        NFSPROC_MKDIR,
        NFSPROC_RMDIR,
        NFSPROC_READDIR,
        NFSPROC_STATFS,
    ];
    assert_eq!((nfs_v2::PROGRAM, nfs_v2::VERSION), (100_003, 2));
    let procs = spec().procedures();
    assert_eq!(procs.len(), numbers.len());
    for (name, number) in numbers {
        let p = procedure(name);
        assert_eq!((p.program, p.version, p.number), (nfs_v2::PROGRAM, nfs_v2::VERSION, number), "{name}");
    }
}
