//! Every procedure's arguments, encoded by the crate and checked against the
//! RFC XDR.
//!
//! Each test asks the interpreter for a valid argument structure, builds the
//! crate's structure from the generated field values, and requires the
//! crate's bytes to equal the reference's. `finish()` then fails if any field
//! the RFC defines was never read, so an argument the crate has no way to
//! express cannot pass.

use nfs_v3::wire::{
    ACCESS3args, COMMIT3args, CREATE3args, FSINFO3args, FSSTAT3args, GETATTR3args, LINK3args, LOOKUP3args, MKDIR3args, MKNOD3args, Nfs3Option, PATHCONF3args, READ3args, READDIR3args, READDIRPLUS3args, READLINK3args, REMOVE3args, RENAME3args, RMDIR3args, SETATTR3args, SYMLINK3args, WRITE3args,
    cookieverf3, createhow3, createverf3, devicedata3, ftype3, mknoddata3, nfspath3, specdata3, stable_how, symlinkdata3,
};
use onc_xdr::{Opaque, Pack};

use crate::fields::{dirop, fh, sattr, time};
use crate::spec::{Vector, spec};

/// The crate's encoding of `args` must be exactly `v`, with every field read.
fn check(v: &Vector, args: &impl Pack) {
    let mut buf = Vec::new();
    let written = args.pack(&mut buf).expect("pack");
    assert_eq!(written, buf.len(), "{}: pack() returned a count that is not what it wrote", v.type_name);
    assert_eq!(args.packed_size(), buf.len(), "{}: packed_size() disagrees with pack()", v.type_name);
    v.assert_encoding(&buf);
    v.finish();
}

/// The three ways a `set_atime` or `set_mtime` can be sent.
const TIME_HOW: [&str; 3] = ["DONT_CHANGE", "SET_TO_SERVER_TIME", "SET_TO_CLIENT_TIME"];

#[test]
fn getattr() {
    let v = spec().generate("GETATTR3args", &[]);
    check(&v, &GETATTR3args { object: fh(&v, "object") });
}

#[test]
fn setattr() {
    // Every attribute set and the guard given; nothing set and no guard; and
    // each way of setting a time.
    for (set_it, guard) in [("TRUE", "TRUE"), ("FALSE", "FALSE")] {
        for how in TIME_HOW {
            let v = spec().generate(
                "SETATTR3args",
                &[("new_attributes.mode.set_it", set_it), ("new_attributes.uid.set_it", set_it), ("new_attributes.gid.set_it", set_it), ("new_attributes.size.set_it", set_it), ("new_attributes.atime.set_it", how), ("new_attributes.mtime.set_it", how), ("guard.check", guard)],
            );
            let guard = if v.bool("guard.check") { Nfs3Option::Some(time(&v, "guard.obj_ctime")) } else { Nfs3Option::None };
            check(&v, &SETATTR3args { object: fh(&v, "object"), new_attributes: sattr(&v, "new_attributes"), guard });
        }
    }
}

#[test]
fn lookup() {
    let v = spec().generate("LOOKUP3args", &[]);
    check(&v, &LOOKUP3args { what: dirop(&v, "what") });
    // A name is bytes: one that is not UTF-8 goes out as it is.
    let v = spec().generate("LOOKUP3args", &[("what.name", "hex:636166e9ff")]);
    check(&v, &LOOKUP3args { what: dirop(&v, "what") });
}

#[test]
fn access() {
    let v = spec().generate("ACCESS3args", &[]);
    check(&v, &ACCESS3args { object: fh(&v, "object"), access: v.u32("access") });
}

#[test]
fn readlink() {
    let v = spec().generate("READLINK3args", &[]);
    check(&v, &READLINK3args { symlink: fh(&v, "symlink") });
}

#[test]
fn read() {
    let v = spec().generate("READ3args", &[]);
    check(&v, &READ3args { file: fh(&v, "file"), offset: v.u64("offset"), count: v.u32("count") });
}

#[test]
fn write() {
    for (name, stable) in [("UNSTABLE", stable_how::UNSTABLE), ("DATA_SYNC", stable_how::DATA_SYNC), ("FILE_SYNC", stable_how::FILE_SYNC)] {
        // Five bytes of data, so the opaque is padded.
        let v = spec().generate("WRITE3args", &[("stable", name), ("data", "hex:0102030405")]);
        assert_eq!(v.u32("stable"), stable as u32);
        let data = v.bytes("data");
        check(&v, &WRITE3args { file: fh(&v, "file"), offset: v.u64("offset"), count: v.u32("count"), stable, data: Opaque::borrowed(&data) });
    }
}

#[test]
fn create() {
    for mode in ["UNCHECKED", "GUARDED"] {
        let v = spec().generate("CREATE3args", &[("how.mode", mode)]);
        let attrs = sattr(&v, "how.obj_attributes");
        let how = if v.u32("how.mode") == 0 { createhow3::UNCHECKED(attrs) } else { createhow3::GUARDED(attrs) };
        check(&v, &CREATE3args { where_: dirop(&v, "where"), how });
    }
    let v = spec().generate("CREATE3args", &[("how.mode", "EXCLUSIVE")]);
    assert_eq!(v.u32("how.mode"), 2);
    check(&v, &CREATE3args { where_: dirop(&v, "where"), how: createhow3::EXCLUSIVE(createverf3(v.fixed("how.verf"))) });
}

#[test]
fn mkdir() {
    let v = spec().generate("MKDIR3args", &[]);
    check(&v, &MKDIR3args { where_: dirop(&v, "where"), attributes: sattr(&v, "attributes") });
}

#[test]
fn symlink() {
    let v = spec().generate("SYMLINK3args", &[]);
    let symlink = symlinkdata3 { symlink_attributes: sattr(&v, "symlink.symlink_attributes"), symlink_data: nfspath3(Opaque::owned(v.bytes("symlink.symlink_data"))) };
    check(&v, &SYMLINK3args { where_: dirop(&v, "where"), symlink });
}

#[test]
fn mknod() {
    for kind in ["NF3CHR", "NF3BLK"] {
        let v = spec().generate("MKNOD3args", &[("what.type", kind)]);
        let device = devicedata3 { dev_attributes: sattr(&v, "what.device.dev_attributes"), spec: specdata3 { specdata1: v.u32("what.device.spec.specdata1"), specdata2: v.u32("what.device.spec.specdata2") } };
        let what = if v.u32("what.type") == 4 { mknoddata3::NF3CHR(device) } else { mknoddata3::NF3BLK(device) };
        check(&v, &MKNOD3args { where_: dirop(&v, "where"), what });
    }
    for kind in ["NF3SOCK", "NF3FIFO"] {
        let v = spec().generate("MKNOD3args", &[("what.type", kind)]);
        let attrs = sattr(&v, "what.pipe_attributes");
        let what = if v.u32("what.type") == 6 { mknoddata3::NF3SOCK(attrs) } else { mknoddata3::NF3FIFO(attrs) };
        check(&v, &MKNOD3args { where_: dirop(&v, "where"), what });
    }
    // The union's default arm: any other type, and no body. A server
    // answers it NFS3ERR_BADTYPE, but it is a request the RFC defines.
    for (kind, other) in [("NF3REG", ftype3::NF3REG), ("NF3DIR", ftype3::NF3DIR), ("NF3LNK", ftype3::NF3LNK)] {
        let v = spec().generate("MKNOD3args", &[("what.type", kind)]);
        assert_eq!(v.u32("what.type"), crate::fields::wire_u32(&other));
        check(&v, &MKNOD3args { where_: dirop(&v, "where"), what: mknoddata3::Other(other) });
    }
}

#[test]
fn remove() {
    let v = spec().generate("REMOVE3args", &[]);
    check(&v, &REMOVE3args { object: dirop(&v, "object") });
}

#[test]
fn rmdir() {
    let v = spec().generate("RMDIR3args", &[]);
    check(&v, &RMDIR3args { object: dirop(&v, "object") });
}

#[test]
fn rename() {
    let v = spec().generate("RENAME3args", &[]);
    check(&v, &RENAME3args { from: dirop(&v, "from"), to: dirop(&v, "to") });
}

#[test]
fn link() {
    let v = spec().generate("LINK3args", &[]);
    check(&v, &LINK3args { file: fh(&v, "file"), link: dirop(&v, "link") });
}

#[test]
fn readdir() {
    let v = spec().generate("READDIR3args", &[]);
    check(&v, &READDIR3args { dir: fh(&v, "dir"), cookie: v.u64("cookie"), cookieverf: cookieverf3(v.fixed("cookieverf")), count: v.u32("count") });
}

#[test]
fn readdirplus() {
    let v = spec().generate("READDIRPLUS3args", &[]);
    check(&v, &READDIRPLUS3args { dir: fh(&v, "dir"), cookie: v.u64("cookie"), cookieverf: cookieverf3(v.fixed("cookieverf")), dircount: v.u32("dircount"), maxcount: v.u32("maxcount") });
}

#[test]
fn fsstat() {
    let v = spec().generate("FSSTAT3args", &[]);
    check(&v, &FSSTAT3args { fsroot: fh(&v, "fsroot") });
}

#[test]
fn fsinfo() {
    let v = spec().generate("FSINFO3args", &[]);
    check(&v, &FSINFO3args { fsroot: fh(&v, "fsroot") });
}

#[test]
fn pathconf() {
    let v = spec().generate("PATHCONF3args", &[]);
    check(&v, &PATHCONF3args { object: fh(&v, "object") });
}

#[test]
fn commit() {
    let v = spec().generate("COMMIT3args", &[]);
    check(&v, &COMMIT3args { file: fh(&v, "file"), offset: v.u64("offset"), count: v.u32("count") });
}

/// The raw client encodes what it is given, so that a caller can send a
/// request the RFC does not allow and see what a server makes of it. A handle
/// over `NFS3_FHSIZE` is one: the crate encodes it, and the strict reference
/// refuses to decode it.
#[test]
fn an_oversized_handle_is_encoded_as_given() {
    let args = GETATTR3args { object: nfs_v3::wire::nfs_fh3 { data: Opaque::owned(vec![0xAB; 65]) } };
    let mut buf = Vec::new();
    args.pack(&mut buf).expect("pack");
    assert_eq!(buf.len(), 4 + 68);
    assert!(spec().decode("GETATTR3args", &buf).is_err());
}
