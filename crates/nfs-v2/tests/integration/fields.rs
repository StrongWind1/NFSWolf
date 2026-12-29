//! Reading the crate's wire types out of a generated vector, and checking
//! decoded ones against it, one RFC field path at a time.

use std::io::Cursor;

use nfs_v2::wire::{DirOpArgs, Nfs2FileAttr, Nfs2FileHandle, Nfs2SetAttr, Timeval};
use onc_xdr::{Pack, Unpack};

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

/// Decode `v` with the crate. Every byte must be consumed, and the crate's
/// encoding of what it decoded must be `v` again, at the size it reports.
pub fn decode<T: Pack + Unpack>(v: &Vector) -> T {
    let mut input = Cursor::new(&v.bytes);
    let (value, used) = T::unpack(&mut input).unwrap_or_else(|e| panic!("{}: the crate cannot decode a valid value: {e}", v.type_name));
    assert_eq!(input.position(), v.bytes.len() as u64, "{}: bytes left undecoded", v.type_name);
    assert_eq!(used, v.bytes.len(), "{}: unpack() returned a count that is not what it read", v.type_name);
    let mut again = Vec::new();
    let written = value.pack(&mut again).expect("pack");
    assert_eq!(written, again.len(), "{}: pack() returned a count that is not what it wrote", v.type_name);
    assert_eq!(value.packed_size(), again.len(), "{}: packed_size() disagrees with pack()", v.type_name);
    v.assert_encoding(&again);
    value
}

pub fn fh(v: &Vector, path: &str) -> Nfs2FileHandle {
    Nfs2FileHandle(v.fixed(path))
}

/// An `nfscookie` is `COOKIESIZE` opaque bytes (RFC 1094 sec. 3.5). The
/// crate holds it as the big-endian word those four bytes spell, so it sends
/// back exactly the bytes a server gave it.
pub fn cookie(v: &Vector, path: &str) -> u32 {
    u32::from_be_bytes(v.fixed(path))
}

pub fn time(v: &Vector, path: &str) -> Timeval {
    Timeval { seconds: v.u32(&at(path, "seconds")), useconds: v.u32(&at(path, "useconds")) }
}

pub fn sattr(v: &Vector, path: &str) -> Nfs2SetAttr {
    Nfs2SetAttr { mode: v.u32(&at(path, "mode")), uid: v.u32(&at(path, "uid")), gid: v.u32(&at(path, "gid")), size: v.u32(&at(path, "size")), atime: time(v, &at(path, "atime")), mtime: time(v, &at(path, "mtime")) }
}

pub fn dirop(v: &Vector, path: &str) -> DirOpArgs {
    DirOpArgs { dir: fh(v, &at(path, "dir")), name: v.string(&at(path, "name")) }
}

pub fn time_eq(v: &Vector, path: &str, t: Timeval) {
    assert_eq!(t.seconds, v.u32(&at(path, "seconds")), "{path}.seconds");
    assert_eq!(t.useconds, v.u32(&at(path, "useconds")), "{path}.useconds");
}

pub fn fh_eq(v: &Vector, path: &str, handle: &Nfs2FileHandle) {
    assert_eq!(handle.0, v.fixed::<32>(path), "{path}");
}

pub fn fattr_eq(v: &Vector, path: &str, a: &Nfs2FileAttr) {
    assert_eq!(wire_u32(&a.ftype), v.u32(&at(path, "type")), "{path}.type");
    assert_eq!(a.mode, v.u32(&at(path, "mode")), "{path}.mode");
    assert_eq!(a.nlink, v.u32(&at(path, "nlink")), "{path}.nlink");
    assert_eq!(a.uid, v.u32(&at(path, "uid")), "{path}.uid");
    assert_eq!(a.gid, v.u32(&at(path, "gid")), "{path}.gid");
    assert_eq!(a.size, v.u32(&at(path, "size")), "{path}.size");
    assert_eq!(a.blocksize, v.u32(&at(path, "blocksize")), "{path}.blocksize");
    assert_eq!(a.rdev, v.u32(&at(path, "rdev")), "{path}.rdev");
    assert_eq!(a.blocks, v.u32(&at(path, "blocks")), "{path}.blocks");
    assert_eq!(a.fsid, v.u32(&at(path, "fsid")), "{path}.fsid");
    assert_eq!(a.fileid, v.u32(&at(path, "fileid")), "{path}.fileid");
    time_eq(v, &at(path, "atime"), a.atime);
    time_eq(v, &at(path, "mtime"), a.mtime);
    time_eq(v, &at(path, "ctime"), a.ctime);
}
