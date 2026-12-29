//! The crate's encodings checked against the XDR of both RFCs.
//!
//! Arguments are built from a generated value and must encode to its bytes;
//! results are generated, decoded by the crate and compared one RFC field at
//! a time. `finish()` fails a test that left a field of the RFC unread.

use std::io::Cursor;

use nfs_mount::wire::{FHSIZE2, FHSIZE3, FhStatus, MNTNAMLEN, MNTPATHLEN, MOUNT_V1, MOUNT_V3, MOUNT_V3_PROC, PROGRAM, dirpath, exports, mountlist, mountres3, mountstat3, v1_proc};
use onc_xdr::{Opaque, Pack, Unpack};

use crate::spec::{Vector, v1, v3};

/// Decode `v` with the crate; every byte must be consumed, and the crate's
/// encoding of the result must be `v` again.
fn decode<T: Pack + Unpack>(v: &Vector) -> T {
    let (value, used) = T::unpack(&mut Cursor::new(&v.bytes)).unwrap_or_else(|e| panic!("{}: the crate cannot decode a valid value: {e}", v.type_name));
    assert_eq!(used, v.bytes.len(), "{}: bytes left undecoded", v.type_name);
    let mut again = Vec::new();
    let written = value.pack(&mut again).expect("pack");
    assert_eq!((written, value.packed_size()), (again.len(), again.len()), "{}: pack() and packed_size() disagree with what was written", v.type_name);
    v.assert_encoding(&again);
    value
}

fn wire_u32(value: &impl Pack) -> u32 {
    let mut buf = Vec::new();
    value.pack(&mut buf).expect("pack");
    u32::from_be_bytes(buf.try_into().expect("one word"))
}

/// MNT and UMNT take a `dirpath`, which is the same string in both versions.
#[test]
fn dirpath_argument() {
    for s in [v1(), v3()] {
        let v = s.generate("dirpath", &[("", "str:/srv/nfs/export")]);
        let mut buf = Vec::new();
        dirpath(Opaque::owned(v.bytes(""))).pack(&mut buf).expect("pack");
        v.assert_encoding(&buf);
        v.finish();
    }
}

#[test]
fn v3_mnt_result() {
    // A granted mount: the handle and the flavors, in the server's order.
    let v = v3().generate("mountres3", &[("mountinfo.auth_flavors.#", "3")]);
    assert_eq!(v.u32("fhs_status"), 0);
    let mountres3::Ok(ok) = decode::<mountres3<'static>>(&v) else { panic!("MNT3_OK decoded as a refusal") };
    assert_eq!(ok.fhandle.0.as_ref(), v.bytes("mountinfo.fhandle"));
    assert_eq!(ok.auth_flavors, v.words("mountinfo.auth_flavors"));
    assert_eq!(ok.auth_flavors.len(), 3);
    v.finish();

    // An export with no flavor listed is still a granted mount.
    let v = v3().generate("mountres3", &[("mountinfo.auth_flavors.#", "0")]);
    let mountres3::Ok(ok) = decode::<mountres3<'static>>(&v) else { panic!("MNT3_OK decoded as a refusal") };
    assert!(ok.auth_flavors.is_empty() && v.words("mountinfo.auth_flavors").is_empty());
    let _ = (v.u32("fhs_status"), v.bytes("mountinfo.fhandle"));
    v.finish();

    // Every refusal the RFC lists is the status alone.
    for (name, value) in v3().enum_members("mountstat3").into_iter().filter(|(_, value)| *value != 0) {
        let v = v3().generate("mountres3", &[("fhs_status", &name)]);
        assert_eq!(v.bytes.len(), 4);
        let mountres3::Err(status) = decode::<mountres3<'static>>(&v) else { panic!("{name} decoded as a grant") };
        assert_eq!(i64::from(wire_u32(&status)), value);
        assert_eq!(u64::from(v.u32("fhs_status")), value as u64);
        assert_eq!(status.to_string(), name);
        assert!(!matches!(status, mountstat3::Unknown(_)), "{name} has no variant");
        v.finish();
    }
    assert_eq!(v3().enum_members("mountstat3").len(), 10);
}

#[test]
fn v1_mnt_result() {
    let v = v1().generate("fhstatus", &[]);
    let granted: FhStatus = decode(&v);
    assert_eq!(granted.status, v.u32("status"));
    assert_eq!(granted.status, 0);
    assert_eq!(granted.fhandle, v.fixed::<32>("directory"));
    v.finish();

    // A refusal is a UNIX error number and nothing after it.
    let v = v1().generate("fhstatus", &[("status", "=13")]);
    assert_eq!(v.bytes.len(), 4);
    let refused: FhStatus = decode(&v);
    assert_eq!(refused.status, v.u32("status"));
    assert_eq!(refused.status, 13);
    v.finish();
}

/// DUMP: a chain of host and directory pairs. The two versions name the
/// fields differently and encode them alike.
#[test]
fn dump_result() {
    for (s, host, dir, next) in [(v3(), "ml_hostname", "ml_directory", "ml_next"), (v1(), "hostname", "directory", "nextentry")] {
        let v = s.generate("mountlist", &[]);
        let list: mountlist<'static, 'static> = decode(&v);
        let mut path = String::new();
        let mut entries = list.0.iter();
        while v.present(&path) {
            let entry = entries.next().expect("an entry the reference sent");
            let at = |field: &str| if path.is_empty() { field.to_owned() } else { format!("{path}.{field}") };
            assert_eq!(entry.ml_hostname.0.as_ref(), v.bytes(&at(host)));
            assert_eq!(entry.ml_directory.0.as_ref(), v.bytes(&at(dir)));
            path = at(next);
        }
        assert!(entries.next().is_none(), "an entry the reference did not send");
        assert_eq!(list.0.len(), 2);
        v.finish();

        // An empty mount table is one word.
        let v = s.generate("mountlist", &[(".?", "0")]);
        assert_eq!(v.bytes, [0, 0, 0, 0]);
        assert!(decode::<mountlist<'static, 'static>>(&v).0.is_empty());
        assert!(!v.present(""));
        v.finish();
    }
}

/// EXPORT: a chain of exports, each with a chain of group names.
#[test]
fn export_result() {
    for (s, ty, dir, groups, group_name, group_next, next) in [(v3(), "exports", "ex_dir", "ex_groups", "gr_name", "gr_next", "ex_next"), (v1(), "exportlist", "filesys", "groups", "grname", "grnext", "next")] {
        let v = s.generate(ty, &[]);
        let list: exports<'static, 'static> = decode(&v);
        let mut path = String::new();
        let mut nodes = list.0.iter();
        while v.present(&path) {
            let node = nodes.next().expect("an export the reference sent");
            let at = |field: &str| if path.is_empty() { field.to_owned() } else { format!("{path}.{field}") };
            assert_eq!(node.ex_dir.0.as_ref(), v.bytes(&at(dir)));
            let mut group = at(groups);
            let mut names = node.ex_groups.0.iter();
            while v.present(&group) {
                assert_eq!(names.next().expect("a group the reference sent").0.as_ref(), v.bytes(&format!("{group}.{group_name}")));
                group = format!("{group}.{group_next}");
            }
            assert!(names.next().is_none(), "a group the reference did not send");
            assert_eq!(node.ex_groups.0.len(), 2);
            path = at(next);
        }
        assert!(nodes.next().is_none(), "an export the reference did not send");
        assert_eq!(list.0.len(), 2);
        v.finish();

        // An export open to everyone lists no group at all.
        let open = format!("{groups}.?");
        let v = s.generate(ty, &[(&open, "0"), (&format!("{next}.?"), "0")]);
        let list: exports<'static, 'static> = decode(&v);
        assert_eq!(list.0.len(), 1);
        assert!(list.0[0].ex_groups.0.is_empty());
        assert_eq!(list.0[0].ex_dir.0.as_ref(), v.bytes(dir));
        assert!(v.present("") && !v.present(groups) && !v.present(next));
        v.finish();
    }
}

#[test]
fn constants_and_procedure_numbers_are_the_rfcs() {
    assert_eq!((PROGRAM, MOUNT_V1, MOUNT_V3), (100_005, 1, 3));
    assert_eq!(MNTPATHLEN as i128, v3().constant("MNTPATHLEN"));
    assert_eq!(MNTNAMLEN as i128, v3().constant("MNTNAMLEN"));
    assert_eq!(FHSIZE3 as i128, v3().constant("FHSIZE3"));
    assert_eq!(MNTPATHLEN as i128, v1().constant("MNTPATHLEN"));
    assert_eq!(MNTNAMLEN as i128, v1().constant("MNTNAMLEN"));
    assert_eq!(FHSIZE2 as i128, v1().constant("FHSIZE"));

    for p in v3().procedures() {
        assert_eq!((p.program, p.version), (PROGRAM, MOUNT_V3));
        let procedure = MOUNT_V3_PROC::try_from(p.number).unwrap_or_else(|_| panic!("{} is not a procedure of the crate", p.name));
        assert_eq!(procedure.to_string(), p.name);
    }
    let v1_numbers = [("MOUNTPROC_NULL", v1_proc::MOUNTPROC_NULL), ("MOUNTPROC_MNT", v1_proc::MOUNTPROC_MNT), ("MOUNTPROC_DUMP", v1_proc::MOUNTPROC_DUMP), ("MOUNTPROC_UMNT", v1_proc::MOUNTPROC_UMNT), ("MOUNTPROC_UMNTALL", v1_proc::MOUNTPROC_UMNTALL), ("MOUNTPROC_EXPORT", v1_proc::MOUNTPROC_EXPORT)];
    for (p, (name, number)) in v1().procedures().iter().zip(v1_numbers) {
        assert_eq!((p.program, p.version), (PROGRAM, MOUNT_V1));
        assert_eq!((p.name.as_str(), p.number), (name, number));
    }
}
