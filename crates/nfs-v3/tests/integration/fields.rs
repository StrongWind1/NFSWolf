//! Reading the crate's wire types out of a generated vector, and checking
//! decoded ones against it, one RFC field path at a time.

use nfs_v3::wire::{Nfs3Option, diropargs3, fattr3, filename3, nfs_fh3, nfstime3, post_op_attr, post_op_fh3, pre_op_attr, sattr3, set_atime, set_mtime, wcc_data};
use onc_xdr::{Opaque, Pack};

use crate::spec::Vector;

/// `prefix.name`, or `name` at the top level.
pub fn at(prefix: &str, name: &str) -> String {
    if prefix.is_empty() { name.to_owned() } else { format!("{prefix}.{name}") }
}

/// The number an enumeration value goes out as.
pub fn wire_u32(value: &impl Pack) -> u32 {
    let mut buf = Vec::new();
    value.pack(&mut buf).expect("pack");
    u32::from_be_bytes(buf.try_into().expect("an enumeration is one word"))
}

pub fn fh(v: &Vector, path: &str) -> nfs_fh3 {
    nfs_fh3 { data: Opaque::owned(v.bytes(&at(path, "data"))) }
}

pub fn time(v: &Vector, path: &str) -> nfstime3 {
    nfstime3 { seconds: v.u32(&at(path, "seconds")), nseconds: v.u32(&at(path, "nseconds")) }
}

pub fn dirop(v: &Vector, path: &str) -> diropargs3<'static> {
    diropargs3 { dir: fh(v, &at(path, "dir")), name: filename3(Opaque::owned(v.bytes(&at(path, "name")))) }
}

/// One of the four `set_it`-switched members of `sattr3`.
fn set<T>(v: &Vector, path: &str, field: &str, read: impl Fn(&str) -> T) -> Nfs3Option<T>
where
    T: Pack + onc_xdr::Unpack,
{
    let member = at(path, field);
    if v.bool(&at(&member, "set_it")) { Nfs3Option::Some(read(&at(&member, field))) } else { Nfs3Option::None }
}

pub fn sattr(v: &Vector, path: &str) -> sattr3 {
    let atime = match v.u32(&at(path, "atime.set_it")) {
        0 => set_atime::DONT_CHANGE,
        1 => set_atime::SET_TO_SERVER_TIME,
        2 => set_atime::SET_TO_CLIENT_TIME(time(v, &at(path, "atime.atime"))),
        other => panic!("time_how {other}"),
    };
    let mtime = match v.u32(&at(path, "mtime.set_it")) {
        0 => set_mtime::DONT_CHANGE,
        1 => set_mtime::SET_TO_SERVER_TIME,
        2 => set_mtime::SET_TO_CLIENT_TIME(time(v, &at(path, "mtime.mtime"))),
        other => panic!("time_how {other}"),
    };
    sattr3 { mode: set(v, path, "mode", |p| v.u32(p)), uid: set(v, path, "uid", |p| v.u32(p)), gid: set(v, path, "gid", |p| v.u32(p)), size: set(v, path, "size", |p| v.u64(p)), atime, mtime }
}

pub fn time_eq(v: &Vector, path: &str, t: nfstime3) {
    assert_eq!(t.seconds, v.u32(&at(path, "seconds")), "{path}.seconds");
    assert_eq!(t.nseconds, v.u32(&at(path, "nseconds")), "{path}.nseconds");
}

pub fn fh_eq(v: &Vector, path: &str, handle: &nfs_fh3) {
    assert_eq!(handle.data.as_ref(), v.bytes(&at(path, "data")), "{path}.data");
}

pub fn fattr_eq(v: &Vector, path: &str, a: &fattr3) {
    assert_eq!(wire_u32(&a.type_), v.u32(&at(path, "type")), "{path}.type");
    assert_eq!(a.mode, v.u32(&at(path, "mode")), "{path}.mode");
    assert_eq!(a.nlink, v.u32(&at(path, "nlink")), "{path}.nlink");
    assert_eq!(a.uid, v.u32(&at(path, "uid")), "{path}.uid");
    assert_eq!(a.gid, v.u32(&at(path, "gid")), "{path}.gid");
    assert_eq!(a.size, v.u64(&at(path, "size")), "{path}.size");
    assert_eq!(a.used, v.u64(&at(path, "used")), "{path}.used");
    assert_eq!(a.rdev.specdata1, v.u32(&at(path, "rdev.specdata1")), "{path}.rdev.specdata1");
    assert_eq!(a.rdev.specdata2, v.u32(&at(path, "rdev.specdata2")), "{path}.rdev.specdata2");
    assert_eq!(a.fsid, v.u64(&at(path, "fsid")), "{path}.fsid");
    assert_eq!(a.fileid, v.u64(&at(path, "fileid")), "{path}.fileid");
    time_eq(v, &at(path, "atime"), a.atime);
    time_eq(v, &at(path, "mtime"), a.mtime);
    time_eq(v, &at(path, "ctime"), a.ctime);
}

pub fn post_attr_eq(v: &Vector, path: &str, a: &post_op_attr) {
    match a {
        Nfs3Option::Some(attrs) => {
            assert!(v.bool(&at(path, "attributes_follow")), "{path}: attributes decoded that were not sent");
            fattr_eq(v, &at(path, "attributes"), attrs);
        },
        Nfs3Option::None => assert!(!v.bool(&at(path, "attributes_follow")), "{path}: attributes sent and not decoded"),
        _ => panic!("{path}: a third state of an optional"),
    }
}

fn pre_attr_eq(v: &Vector, path: &str, a: &pre_op_attr) {
    match a {
        Nfs3Option::Some(attrs) => {
            assert!(v.bool(&at(path, "attributes_follow")), "{path}: attributes decoded that were not sent");
            assert_eq!(attrs.size, v.u64(&at(path, "attributes.size")), "{path}.attributes.size");
            time_eq(v, &at(path, "attributes.mtime"), attrs.mtime);
            time_eq(v, &at(path, "attributes.ctime"), attrs.ctime);
        },
        Nfs3Option::None => assert!(!v.bool(&at(path, "attributes_follow")), "{path}: attributes sent and not decoded"),
        _ => panic!("{path}: a third state of an optional"),
    }
}

pub fn wcc_eq(v: &Vector, path: &str, wcc: &wcc_data) {
    pre_attr_eq(v, &at(path, "before"), &wcc.before);
    post_attr_eq(v, &at(path, "after"), &wcc.after);
}

pub fn post_fh_eq(v: &Vector, path: &str, handle: &post_op_fh3) {
    match handle {
        Nfs3Option::Some(h) => {
            assert!(v.bool(&at(path, "handle_follows")), "{path}: a handle decoded that was not sent");
            fh_eq(v, &at(path, "handle"), h);
        },
        Nfs3Option::None => assert!(!v.bool(&at(path, "handle_follows")), "{path}: a handle sent and not decoded"),
        _ => panic!("{path}: a third state of an optional"),
    }
}
