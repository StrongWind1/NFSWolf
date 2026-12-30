//! Every procedure's results, generated from the RFC XDR and decoded by the
//! crate.
//!
//! Each test asks the interpreter for a valid result, on success and on
//! failure, decodes it with the crate, and compares what came out with the
//! generated value one RFC field at a time. `finish()` then fails if any
//! field the RFC defines was never compared, so a field the crate drops or
//! misplaces cannot pass. The crate's re-encoding of what it decoded must
//! also be the reference's bytes.

use std::io::Cursor;

use nfs_v3::Nfs3Error;
use nfs_v3::wire::{NFS_PROGRAM, Nfs3Result, createmode3, ftype3, nfsstat3, stable_how, time_how};
use onc_xdr::{Pack, Unpack};

use crate::fields::{at, fattr_eq, fh_eq, post_attr_eq, post_fh_eq, time_eq, wcc_eq, wire_u32};
use crate::spec::{Vector, spec};

/// Decode `v` with the crate; every byte must be consumed, and the crate's
/// encoding of the result must be `v` again.
fn decode<T: Pack + Unpack>(v: &Vector) -> T {
    let (value, used) = T::unpack(&mut Cursor::new(&v.bytes)).unwrap_or_else(|e| panic!("{}: the crate cannot decode a valid value: {e}", v.type_name));
    assert_eq!(used, v.bytes.len(), "{}: bytes left undecoded", v.type_name);
    let mut again = Vec::new();
    value.pack(&mut again).expect("pack");
    v.assert_encoding(&again);
    value
}

/// A successful result of type `name`, with `choices` steering its fields.
fn good<T: Pack + Unpack, F>(name: &str, choices: &[(&str, &str)]) -> (Vector, T)
where
    Nfs3Result<T, F>: Pack + Unpack,
    F: std::fmt::Debug,
{
    let v = spec().generate(name, choices);
    assert_eq!(v.u32("status"), 0, "{name}: the default result is a success");
    let Nfs3Result::Ok(body) = decode::<Nfs3Result<T, F>>(&v) else { panic!("{name}: NFS3_OK decoded as a failure") };
    (v, body)
}

/// A failed result of type `name` with `status`, and its failure body.
fn bad<T, F: Pack + Unpack>(name: &str, status: &str, choices: &[(&str, &str)]) -> (Vector, F)
where
    Nfs3Result<T, F>: Pack + Unpack,
    T: std::fmt::Debug,
{
    let mut all = vec![("status", status)];
    all.extend_from_slice(choices);
    let v = spec().generate(name, &all);
    let Nfs3Result::Err((got, body)) = decode::<Nfs3Result<T, F>>(&v) else { panic!("{name}: {status} decoded as a success") };
    assert_eq!(wire_u32(&got), v.u32("status"), "{name}: status");
    assert_eq!(got.to_string(), status, "{name}: status name");
    (v, body)
}

/// Both states of an optional: sent, and left out.
const BOTH: [&str; 2] = ["TRUE", "FALSE"];

#[test]
fn getattr() {
    let (v, ok) = good::<nfs_v3::wire::GETATTR3resok, onc_xdr::Void>("GETATTR3res", &[]);
    fattr_eq(&v, "resok.obj_attributes", &ok.obj_attributes);
    v.finish();
    // Every file type the RFC lists arrives as itself.
    for (name, value) in spec().enum_members("ftype3") {
        let (v, ok) = good::<nfs_v3::wire::GETATTR3resok, onc_xdr::Void>("GETATTR3res", &[("resok.obj_attributes.type", &name)]);
        assert_eq!(i64::from(wire_u32(&ok.obj_attributes.type_)), value);
        assert_eq!(ok.obj_attributes.type_.to_string(), name);
        fattr_eq(&v, "resok.obj_attributes", &ok.obj_attributes);
        v.finish();
    }
    // The failure arm is void: the status and nothing after it.
    let (v, _void) = bad::<nfs_v3::wire::GETATTR3resok, onc_xdr::Void>("GETATTR3res", "NFS3ERR_STALE", &[]);
    assert_eq!(v.bytes.len(), 4);
    v.finish();
}

#[test]
fn setattr() {
    for before in BOTH {
        for after in BOTH {
            let (v, ok) = good::<nfs_v3::wire::SETATTR3resok, nfs_v3::wire::SETATTR3resfail>("SETATTR3res", &[("resok.obj_wcc.before.attributes_follow", before), ("resok.obj_wcc.after.attributes_follow", after)]);
            wcc_eq(&v, "resok.obj_wcc", &ok.obj_wcc);
            v.finish();
        }
    }
    let (v, fail) = bad::<nfs_v3::wire::SETATTR3resok, nfs_v3::wire::SETATTR3resfail>("SETATTR3res", "NFS3ERR_NOT_SYNC", &[]);
    wcc_eq(&v, "resfail.obj_wcc", &fail.obj_wcc);
    v.finish();
}

#[test]
fn lookup() {
    for follow in BOTH {
        let (v, ok) = good::<nfs_v3::wire::LOOKUP3resok, nfs_v3::wire::LOOKUP3resfail>("LOOKUP3res", &[("resok.obj_attributes.attributes_follow", follow), ("resok.dir_attributes.attributes_follow", follow)]);
        fh_eq(&v, "resok.object", &ok.object);
        post_attr_eq(&v, "resok.obj_attributes", &ok.obj_attributes);
        post_attr_eq(&v, "resok.dir_attributes", &ok.dir_attributes);
        v.finish();
        let (v, fail) = bad::<nfs_v3::wire::LOOKUP3resok, nfs_v3::wire::LOOKUP3resfail>("LOOKUP3res", "NFS3ERR_NOENT", &[("resfail.dir_attributes.attributes_follow", follow)]);
        post_attr_eq(&v, "resfail.dir_attributes", &fail.dir_attributes);
        v.finish();
    }
}

#[test]
fn access() {
    let (v, ok) = good::<nfs_v3::wire::ACCESS3resok, nfs_v3::wire::ACCESS3resfail>("ACCESS3res", &[]);
    post_attr_eq(&v, "resok.obj_attributes", &ok.obj_attributes);
    assert_eq!(ok.access, v.u32("resok.access"));
    v.finish();
    let (v, fail) = bad::<nfs_v3::wire::ACCESS3resok, nfs_v3::wire::ACCESS3resfail>("ACCESS3res", "NFS3ERR_BADHANDLE", &[]);
    post_attr_eq(&v, "resfail.obj_attributes", &fail.obj_attributes);
    v.finish();
}

#[test]
fn readlink() {
    // A target that is not UTF-8 is still the target.
    let (v, ok) = good::<nfs_v3::wire::READLINK3resok<'static>, nfs_v3::wire::READLINK3resfail>("READLINK3res", &[("resok.data", "hex:2f746d702fe9ff")]);
    post_attr_eq(&v, "resok.symlink_attributes", &ok.symlink_attributes);
    assert_eq!(ok.data.as_ref(), v.bytes("resok.data"));
    v.finish();
    let (v, fail) = bad::<nfs_v3::wire::READLINK3resok<'static>, nfs_v3::wire::READLINK3resfail>("READLINK3res", "NFS3ERR_INVAL", &[]);
    post_attr_eq(&v, "resfail.symlink_attributes", &fail.symlink_attributes);
    v.finish();
}

#[test]
fn read() {
    for eof in BOTH {
        let (v, ok) = good::<nfs_v3::wire::READ3resok<'static>, nfs_v3::wire::READ3resfail>("READ3res", &[("resok.eof", eof), ("resok.data", "hex:00010203040506")]);
        post_attr_eq(&v, "resok.file_attributes", &ok.file_attributes);
        assert_eq!(ok.count, v.u32("resok.count"));
        assert_eq!(ok.eof, v.bool("resok.eof"));
        assert_eq!(ok.data.as_ref(), v.bytes("resok.data"));
        v.finish();
    }
    let (v, fail) = bad::<nfs_v3::wire::READ3resok<'static>, nfs_v3::wire::READ3resfail>("READ3res", "NFS3ERR_ACCES", &[]);
    post_attr_eq(&v, "resfail.file_attributes", &fail.file_attributes);
    v.finish();
}

#[test]
fn write() {
    for (name, committed) in [("UNSTABLE", stable_how::UNSTABLE), ("DATA_SYNC", stable_how::DATA_SYNC), ("FILE_SYNC", stable_how::FILE_SYNC)] {
        let (v, ok) = good::<nfs_v3::wire::WRITE3resok, nfs_v3::wire::WRITE3resfail>("WRITE3res", &[("resok.committed", name)]);
        wcc_eq(&v, "resok.file_wcc", &ok.file_wcc);
        assert_eq!(ok.count, v.u32("resok.count"));
        assert_eq!(ok.committed, committed);
        assert_eq!(ok.committed as u32, v.u32("resok.committed"));
        assert_eq!(ok.verf.0, v.fixed::<8>("resok.verf"));
        v.finish();
    }
    let (v, fail) = bad::<nfs_v3::wire::WRITE3resok, nfs_v3::wire::WRITE3resfail>("WRITE3res", "NFS3ERR_DQUOT", &[]);
    wcc_eq(&v, "resfail.file_wcc", &fail.file_wcc);
    v.finish();
}

/// CREATE, MKDIR, SYMLINK and MKNOD answer with the same three fields.
macro_rules! creating {
    ($test:ident, $res:literal, $ok:ty, $fail:ty, $error:literal) => {
        #[test]
        fn $test() {
            for follow in BOTH {
                let (v, ok) = good::<$ok, $fail>($res, &[("resok.obj.handle_follows", follow), ("resok.obj_attributes.attributes_follow", follow)]);
                post_fh_eq(&v, "resok.obj", &ok.obj);
                post_attr_eq(&v, "resok.obj_attributes", &ok.obj_attributes);
                wcc_eq(&v, "resok.dir_wcc", &ok.dir_wcc);
                v.finish();
            }
            let (v, fail) = bad::<$ok, $fail>($res, $error, &[]);
            wcc_eq(&v, "resfail.dir_wcc", &fail.dir_wcc);
            v.finish();
        }
    };
}

creating!(create, "CREATE3res", nfs_v3::wire::CREATE3resok, nfs_v3::wire::CREATE3resfail, "NFS3ERR_EXIST");
creating!(mkdir, "MKDIR3res", nfs_v3::wire::MKDIR3resok, nfs_v3::wire::MKDIR3resfail, "NFS3ERR_NOSPC");
creating!(symlink, "SYMLINK3res", nfs_v3::wire::SYMLINK3resok, nfs_v3::wire::SYMLINK3resfail, "NFS3ERR_NAMETOOLONG");
creating!(mknod, "MKNOD3res", nfs_v3::wire::MKNOD3resok, nfs_v3::wire::MKNOD3resfail, "NFS3ERR_BADTYPE");

/// REMOVE and RMDIR answer with the directory's `wcc_data`, either way.
macro_rules! removing {
    ($test:ident, $res:literal, $ok:ty, $fail:ty, $error:literal) => {
        #[test]
        fn $test() {
            let (v, ok) = good::<$ok, $fail>($res, &[]);
            wcc_eq(&v, "resok.dir_wcc", &ok.dir_wcc);
            v.finish();
            let (v, fail) = bad::<$ok, $fail>($res, $error, &[("resfail.dir_wcc.before.attributes_follow", "FALSE")]);
            wcc_eq(&v, "resfail.dir_wcc", &fail.dir_wcc);
            v.finish();
        }
    };
}

removing!(remove, "REMOVE3res", nfs_v3::wire::REMOVE3resok, nfs_v3::wire::REMOVE3resfail, "NFS3ERR_ROFS");
removing!(rmdir, "RMDIR3res", nfs_v3::wire::RMDIR3resok, nfs_v3::wire::RMDIR3resfail, "NFS3ERR_NOTEMPTY");

#[test]
fn rename() {
    let (v, ok) = good::<nfs_v3::wire::RENAME3resok, nfs_v3::wire::RENAME3resfail>("RENAME3res", &[]);
    wcc_eq(&v, "resok.fromdir_wcc", &ok.fromdir_wcc);
    wcc_eq(&v, "resok.todir_wcc", &ok.todir_wcc);
    v.finish();
    let (v, fail) = bad::<nfs_v3::wire::RENAME3resok, nfs_v3::wire::RENAME3resfail>("RENAME3res", "NFS3ERR_XDEV", &[]);
    wcc_eq(&v, "resfail.fromdir_wcc", &fail.fromdir_wcc);
    wcc_eq(&v, "resfail.todir_wcc", &fail.todir_wcc);
    v.finish();
}

#[test]
fn link() {
    let (v, ok) = good::<nfs_v3::wire::LINK3resok, nfs_v3::wire::LINK3resfail>("LINK3res", &[]);
    post_attr_eq(&v, "resok.file_attributes", &ok.file_attributes);
    wcc_eq(&v, "resok.linkdir_wcc", &ok.linkdir_wcc);
    v.finish();
    let (v, fail) = bad::<nfs_v3::wire::LINK3resok, nfs_v3::wire::LINK3resfail>("LINK3res", "NFS3ERR_MLINK", &[]);
    post_attr_eq(&v, "resfail.file_attributes", &fail.file_attributes);
    wcc_eq(&v, "resfail.linkdir_wcc", &fail.linkdir_wcc);
    v.finish();
}

#[test]
fn readdir() {
    for eof in BOTH {
        let (v, ok) = good::<nfs_v3::wire::READDIR3resok<'static>, nfs_v3::wire::READDIR3resfail>("READDIR3res", &[("resok.reply.eof", eof)]);
        post_attr_eq(&v, "resok.dir_attributes", &ok.dir_attributes);
        assert_eq!(ok.cookieverf.0, v.fixed::<8>("resok.cookieverf"));
        // `entry3 *entries` is a chain of optionals; the crate reads it as a list.
        let mut path = "resok.reply.entries".to_owned();
        let mut entries = ok.reply.entries.0.iter();
        while v.present(&path) {
            let entry = entries.next().expect("an entry the reference sent");
            assert_eq!(entry.fileid, v.u64(&at(&path, "fileid")));
            assert_eq!(entry.name.as_ref(), v.bytes(&at(&path, "name")));
            assert_eq!(entry.cookie, v.u64(&at(&path, "cookie")));
            path.push_str(".nextentry");
        }
        assert!(entries.next().is_none(), "an entry the reference did not send");
        assert_eq!(ok.reply.entries.0.len(), 2);
        assert_eq!(ok.reply.eof, v.bool("resok.reply.eof"));
        v.finish();
    }
    // An empty directory page: no entries at all.
    let (v, ok) = good::<nfs_v3::wire::READDIR3resok<'static>, nfs_v3::wire::READDIR3resfail>("READDIR3res", &[("resok.reply.entries.?", "0")]);
    assert!(!v.present("resok.reply.entries"));
    assert!(ok.reply.entries.0.is_empty());
    post_attr_eq(&v, "resok.dir_attributes", &ok.dir_attributes);
    let _ = (v.fixed::<8>("resok.cookieverf"), v.bool("resok.reply.eof"));
    v.finish();
    let (v, fail) = bad::<nfs_v3::wire::READDIR3resok<'static>, nfs_v3::wire::READDIR3resfail>("READDIR3res", "NFS3ERR_BAD_COOKIE", &[]);
    post_attr_eq(&v, "resfail.dir_attributes", &fail.dir_attributes);
    v.finish();
}

#[test]
fn readdirplus() {
    // Entries with attributes and handles, and entries with neither, which a
    // server may send for any entry.
    for follow in BOTH {
        let (v, ok) = good::<nfs_v3::wire::READDIRPLUS3resok<'static>, nfs_v3::wire::READDIRPLUS3resfail>(
            "READDIRPLUS3res",
            &[("resok.reply.entries.name_attributes.attributes_follow", follow), ("resok.reply.entries.name_handle.handle_follows", follow), ("resok.reply.entries.nextentry.name_attributes.attributes_follow", follow), ("resok.reply.entries.nextentry.name_handle.handle_follows", follow)],
        );
        post_attr_eq(&v, "resok.dir_attributes", &ok.dir_attributes);
        assert_eq!(ok.cookieverf.0, v.fixed::<8>("resok.cookieverf"));
        let mut path = "resok.reply.entries".to_owned();
        let mut entries = ok.reply.entries.0.iter();
        while v.present(&path) {
            let entry = entries.next().expect("an entry the reference sent");
            assert_eq!(entry.fileid, v.u64(&at(&path, "fileid")));
            assert_eq!(entry.name.as_ref(), v.bytes(&at(&path, "name")));
            assert_eq!(entry.cookie, v.u64(&at(&path, "cookie")));
            post_attr_eq(&v, &at(&path, "name_attributes"), &entry.name_attributes);
            post_fh_eq(&v, &at(&path, "name_handle"), &entry.name_handle);
            path.push_str(".nextentry");
        }
        assert!(entries.next().is_none(), "an entry the reference did not send");
        assert_eq!(ok.reply.entries.0.len(), 2);
        assert_eq!(ok.reply.eof, v.bool("resok.reply.eof"));
        v.finish();
    }
    let (v, fail) = bad::<nfs_v3::wire::READDIRPLUS3resok<'static>, nfs_v3::wire::READDIRPLUS3resfail>("READDIRPLUS3res", "NFS3ERR_NOTSUPP", &[]);
    post_attr_eq(&v, "resfail.dir_attributes", &fail.dir_attributes);
    v.finish();
}

#[test]
fn fsstat() {
    let (v, ok) = good::<nfs_v3::wire::FSSTAT3resok, nfs_v3::wire::FSSTAT3resfail>("FSSTAT3res", &[]);
    post_attr_eq(&v, "resok.obj_attributes", &ok.obj_attributes);
    assert_eq!(ok.tbytes, v.u64("resok.tbytes"));
    assert_eq!(ok.fbytes, v.u64("resok.fbytes"));
    assert_eq!(ok.abytes, v.u64("resok.abytes"));
    assert_eq!(ok.tfiles, v.u64("resok.tfiles"));
    assert_eq!(ok.ffiles, v.u64("resok.ffiles"));
    assert_eq!(ok.afiles, v.u64("resok.afiles"));
    assert_eq!(ok.invarsec, v.u32("resok.invarsec"));
    v.finish();
    let (v, fail) = bad::<nfs_v3::wire::FSSTAT3resok, nfs_v3::wire::FSSTAT3resfail>("FSSTAT3res", "NFS3ERR_IO", &[]);
    post_attr_eq(&v, "resfail.obj_attributes", &fail.obj_attributes);
    v.finish();
}

#[test]
fn fsinfo() {
    let (v, ok) = good::<nfs_v3::wire::FSINFO3resok, nfs_v3::wire::FSINFO3resfail>("FSINFO3res", &[]);
    post_attr_eq(&v, "resok.obj_attributes", &ok.obj_attributes);
    assert_eq!(ok.rtmax, v.u32("resok.rtmax"));
    assert_eq!(ok.rtpref, v.u32("resok.rtpref"));
    assert_eq!(ok.rtmult, v.u32("resok.rtmult"));
    assert_eq!(ok.wtmax, v.u32("resok.wtmax"));
    assert_eq!(ok.wtpref, v.u32("resok.wtpref"));
    assert_eq!(ok.wtmult, v.u32("resok.wtmult"));
    assert_eq!(ok.dtpref, v.u32("resok.dtpref"));
    assert_eq!(ok.maxfilesize, v.u64("resok.maxfilesize"));
    time_eq(&v, "resok.time_delta", ok.time_delta);
    assert_eq!(ok.properties, v.u32("resok.properties"));
    v.finish();
    let (v, fail) = bad::<nfs_v3::wire::FSINFO3resok, nfs_v3::wire::FSINFO3resfail>("FSINFO3res", "NFS3ERR_SERVERFAULT", &[]);
    post_attr_eq(&v, "resfail.obj_attributes", &fail.obj_attributes);
    v.finish();
}

#[test]
fn pathconf() {
    // The four flags are independent: set each alone, so that two in the
    // wrong order cannot cancel out.
    let flags = ["resok.no_trunc", "resok.chown_restricted", "resok.case_insensitive", "resok.case_preserving"];
    for set in flags {
        let choices: Vec<(&str, &str)> = flags.iter().map(|&f| (f, if f == set { "TRUE" } else { "FALSE" })).collect();
        let (v, ok) = good::<nfs_v3::wire::PATHCONF3resok, nfs_v3::wire::PATHCONF3resfail>("PATHCONF3res", &choices);
        post_attr_eq(&v, "resok.obj_attributes", &ok.obj_attributes);
        assert_eq!(ok.linkmax, v.u32("resok.linkmax"));
        assert_eq!(ok.name_max, v.u32("resok.name_max"));
        assert_eq!(ok.no_trunc, v.bool("resok.no_trunc"));
        assert_eq!(ok.chown_restricted, v.bool("resok.chown_restricted"));
        assert_eq!(ok.case_insensitive, v.bool("resok.case_insensitive"));
        assert_eq!(ok.case_preserving, v.bool("resok.case_preserving"));
        assert_eq!([ok.no_trunc, ok.chown_restricted, ok.case_insensitive, ok.case_preserving].iter().filter(|&&b| b).count(), 1);
        v.finish();
    }
    let (v, fail) = bad::<nfs_v3::wire::PATHCONF3resok, nfs_v3::wire::PATHCONF3resfail>("PATHCONF3res", "NFS3ERR_STALE", &[]);
    post_attr_eq(&v, "resfail.obj_attributes", &fail.obj_attributes);
    v.finish();
}

#[test]
fn commit() {
    let (v, ok) = good::<nfs_v3::wire::COMMIT3resok, nfs_v3::wire::COMMIT3resfail>("COMMIT3res", &[]);
    wcc_eq(&v, "resok.file_wcc", &ok.file_wcc);
    assert_eq!(ok.verf.0, v.fixed::<8>("resok.verf"));
    v.finish();
    let (v, fail) = bad::<nfs_v3::wire::COMMIT3resok, nfs_v3::wire::COMMIT3resfail>("COMMIT3res", "NFS3ERR_IO", &[]);
    wcc_eq(&v, "resfail.file_wcc", &fail.file_wcc);
    v.finish();
}

// ---------------------------------------------------------------------------
// Enumerations, constants and the procedure table
// ---------------------------------------------------------------------------

/// Every status of RFC 1813 sec. 2.5 decodes to its own variant, prints the
/// RFC's name, and maps to an error unless it is `NFS3_OK`.
#[test]
fn every_status_has_its_variant() {
    let members = spec().enum_members("nfsstat3");
    assert_eq!(members.len(), 29);
    for (name, value) in members {
        let (status, _) = nfsstat3::unpack(&mut Cursor::new((value as u32).to_be_bytes())).expect("unpack");
        assert_eq!(status.to_string(), name);
        assert!(!matches!(status, nfsstat3::Unknown(_)), "{name} has no variant");
        assert_eq!(i64::from(wire_u32(&status)), value);
        match Nfs3Error::from_nfsstat3(status) {
            None => assert_eq!(name, "NFS3_OK"),
            Some(error) => {
                assert!(!matches!(error, Nfs3Error::Unknown(_)), "{name} has no error");
                assert!(error.to_string().starts_with(&format!("{name}:")), "{error}");
            },
        }
    }
    // A status the RFC does not list is kept, not refused: a server that
    // sends one has still answered.
    let (status, _) = nfsstat3::unpack(&mut Cursor::new(10_009u32.to_be_bytes())).expect("unpack");
    assert_eq!(status, nfsstat3::Unknown(10_009));
    assert_eq!(Nfs3Error::from_nfsstat3(status), Some(Nfs3Error::Unknown(10_009)));
}

#[test]
fn enumerations_have_the_rfcs_values() {
    let value = |ty: &str, name: &str| spec().enum_members(ty).into_iter().find(|(n, _)| n == name).unwrap_or_else(|| panic!("{ty} has no {name}")).1 as u32;
    for (name, crate_value) in [("NF3REG", ftype3::NF3REG), ("NF3DIR", ftype3::NF3DIR), ("NF3BLK", ftype3::NF3BLK), ("NF3CHR", ftype3::NF3CHR), ("NF3LNK", ftype3::NF3LNK), ("NF3SOCK", ftype3::NF3SOCK), ("NF3FIFO", ftype3::NF3FIFO)] {
        assert_eq!(wire_u32(&crate_value), value("ftype3", name));
    }
    assert_eq!(spec().enum_members("ftype3").len(), 7);
    for (name, crate_value) in [("UNSTABLE", stable_how::UNSTABLE), ("DATA_SYNC", stable_how::DATA_SYNC), ("FILE_SYNC", stable_how::FILE_SYNC)] {
        assert_eq!(crate_value as u32, value("stable_how", name));
    }
    for (name, crate_value) in [("UNCHECKED", createmode3::UNCHECKED), ("GUARDED", createmode3::GUARDED), ("EXCLUSIVE", createmode3::EXCLUSIVE)] {
        assert_eq!(crate_value as u32, value("createmode3", name));
    }
    for (name, crate_value) in [("DONT_CHANGE", time_how::DONT_CHANGE), ("SET_TO_SERVER_TIME", time_how::SET_TO_SERVER_TIME), ("SET_TO_CLIENT_TIME", time_how::SET_TO_CLIENT_TIME)] {
        assert_eq!(crate_value as u32, value("time_how", name));
    }
}

#[test]
fn constants_have_the_rfcs_values() {
    use nfs_v3::wire::{ACCESS3_DELETE, ACCESS3_EXECUTE, ACCESS3_EXTEND, ACCESS3_LOOKUP, ACCESS3_MODIFY, ACCESS3_READ, FSF3_CANSETTIME, FSF3_HOMOGENEOUS, FSF3_LINK, FSF3_SYMLINK, NFS3_COOKIEVERFSIZE, NFS3_CREATEVERFSIZE, NFS3_FHSIZE, NFS3_WRITEVERFSIZE};
    let s = spec();
    for (name, value) in [("ACCESS3_READ", ACCESS3_READ), ("ACCESS3_LOOKUP", ACCESS3_LOOKUP), ("ACCESS3_MODIFY", ACCESS3_MODIFY), ("ACCESS3_EXTEND", ACCESS3_EXTEND), ("ACCESS3_DELETE", ACCESS3_DELETE), ("ACCESS3_EXECUTE", ACCESS3_EXECUTE)] {
        assert_eq!(i128::from(value), s.constant(name), "{name}");
    }
    assert_eq!(nfs_v3::access::ALL, 0x3f);
    for (name, value) in [("FSF3_LINK", FSF3_LINK), ("FSF3_SYMLINK", FSF3_SYMLINK), ("FSF3_HOMOGENEOUS", FSF3_HOMOGENEOUS), ("FSF3_CANSETTIME", FSF3_CANSETTIME)] {
        assert_eq!(i128::from(value), s.constant(name), "{name}");
    }
    for (name, value) in [("NFS3_FHSIZE", NFS3_FHSIZE), ("NFS3_COOKIEVERFSIZE", NFS3_COOKIEVERFSIZE), ("NFS3_CREATEVERFSIZE", NFS3_CREATEVERFSIZE), ("NFS3_WRITEVERFSIZE", NFS3_WRITEVERFSIZE)] {
        assert_eq!(value as i128, s.constant(name), "{name}");
    }
}

/// The crate's procedure numbers are the table's, name for name.
#[test]
fn procedure_numbers_are_the_tables() {
    assert_eq!((nfs_v3::PROGRAM, nfs_v3::VERSION), (100_003, 3));
    for p in spec().procedures() {
        assert_eq!((p.program, p.version), (nfs_v3::PROGRAM, nfs_v3::VERSION));
        let procedure = NFS_PROGRAM::try_from(p.number).unwrap_or_else(|_| panic!("{} ({}) is not a procedure of the crate", p.name, p.number));
        assert_eq!(procedure.to_string(), p.name);
        assert_eq!(procedure as u32, p.number);
    }
    assert!(NFS_PROGRAM::try_from(22).is_err());
}
