//! NFSv4.0 end to end: the namespace, attributes, and state kept under
//! sequenced state-owners.

use nfs_v4::attr::Attr4;
use nfs_v4::wire::{ACCESS4_LOOKUP, ACCESS4_READ, OPEN4_SHARE_ACCESS_BOTH, OPEN4_SHARE_ACCESS_READ, OPEN4_SHARE_DENY_WRITE};
use nfs_v4::{ArgOp, AttrRequest, CreateType4, Fattr4, LockType4, MinorVersion, Nfs4Error, Nfs4FileType, Nfs4Status, OpenRequest, StableHow4, Stateid4};

use super::{direct, pattern, server};
use crate::mock::{ROOT, StateKind};

fn opens(kind: &StateKind) -> bool {
    matches!(kind, StateKind::Open { .. })
}

fn locks(kind: &StateKind) -> bool {
    matches!(kind, StateKind::Lock { .. })
}

#[tokio::test]
async fn the_namespace_is_walked_by_lookup() {
    let server = server();
    let client = direct(&server);
    assert_eq!(client.minor_version(), MinorVersion::V40);

    let root = client.get_root_fh().await.unwrap();
    assert_eq!(client.get_public_fh().await.unwrap(), root);
    let etc = client.lookup_fh(&["etc"]).await.unwrap();
    let hostname = client.lookup_from_fh(&etc, &["hostname"]).await.unwrap();
    assert_eq!(client.lookup_fh(&["etc", "hostname"]).await.unwrap(), hostname);
    assert_eq!(client.lookupp(&etc).await.unwrap(), root);
    assert_eq!(client.lookup_from_fh(&etc, &[] as &[&str]).await.unwrap(), etc, "no components: the handle given, and no round trip");

    let (fh, info) = client.lookup(&etc, "hostname").await.unwrap();
    assert_eq!(fh, hostname);
    assert_eq!((info.ftype, info.size, info.mode, info.numlinks), (Some(Nfs4FileType::Regular), Some(9), Some(0o644), Some(1)));
    assert_eq!((info.owner.as_deref(), info.owner_group.as_deref()), (Some("0"), Some("0")));
    assert!(info.fileid.is_some() && info.change.is_some() && info.time_modify.is_some());

    let err = client.lookup(&etc, "nothing").await.expect_err("no such name");
    assert!(err.is_not_found(), "{err:?}");
    assert!(client.lookup_fh(&["etc", "hostname", "x"]).await.is_err(), "a file is not a directory");
    // The root has no parent.
    assert!(client.lookupp(&root).await.expect_err("LOOKUPP at the root").is_not_found());
    // A handle the server never issued.
    let err = client.getattr(b"bogus").await.expect_err("a made-up handle");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::BadHandle));
    server.assert_clean();
}

#[tokio::test]
async fn attributes_are_read_asked_for_and_set() {
    let server = server();
    let client = direct(&server);
    let hostname = client.lookup_fh(&["etc", "hostname"]).await.unwrap();

    let info = client.getattr(&hostname).await.unwrap();
    assert_eq!((info.ftype, info.size), (Some(Nfs4FileType::Regular), Some(9)));
    assert_eq!(client.getattr(&client.get_root_fh().await.unwrap()).await.unwrap().ftype, Some(Nfs4FileType::Directory));
    assert_eq!(client.getattr(&client.lookup_fh(&["link"]).await.unwrap()).await.unwrap().ftype, Some(Nfs4FileType::Symlink));

    // Only what the server supports comes back, however much is asked.
    let attrs = client.getattr_request(&hostname, AttrRequest::of(&[nfs_v4::attr::FATTR4_SIZE, nfs_v4::attr::FATTR4_LEASE_TIME, nfs_v4::attr::FATTR4_HIDDEN])).await.unwrap();
    assert_eq!((attrs.size, attrs.lease_time), (Some(9), Some(90)));
    assert_eq!(client.transfer_limits(&hostname).await.unwrap(), (Some(1 << 20), Some(1 << 20)));

    // Mode and owner; the reply says which were set.
    let set = client.setattr(&hostname, Stateid4::ANONYMOUS, Fattr4::from_attrs([Attr4::Mode(0o600), Attr4::Owner("1000".into())]).unwrap()).await.unwrap();
    assert_eq!(nfs_v4::attr::bitmap_bits(&set).collect::<Vec<_>>(), [nfs_v4::attr::FATTR4_MODE, nfs_v4::attr::FATTR4_OWNER]);
    let info = client.getattr(&hostname).await.unwrap();
    assert_eq!((info.mode, info.owner.as_deref()), (Some(0o600), Some("1000")));

    // Truncation by size.
    let _set = client.setattr(&hostname, Stateid4::ANONYMOUS, Fattr4::from_attrs([Attr4::Size(4)]).unwrap()).await.unwrap();
    assert_eq!(client.read_chunk(&hostname, 0, 100).await.unwrap(), (b"mock".to_vec(), true));

    // An attribute the server cannot set: the status arrives as a status,
    // with the (empty) bitmap of what was set consumed behind it.
    let err = client.setattr(&hostname, Stateid4::ANONYMOUS, Fattr4::from_attrs([Attr4::Hidden(true)]).unwrap()).await.expect_err("not settable");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::AttrNotSupp));

    // VERIFY passes when the attributes match and NVERIFY when they differ.
    let now = Fattr4::from_attrs([Attr4::Size(4)]).unwrap();
    let other = Fattr4::from_attrs([Attr4::Size(5)]).unwrap();
    client.verify(&hostname, now.clone()).await.unwrap();
    client.nverify(&hostname, other.clone()).await.unwrap();
    assert_eq!(client.verify(&hostname, other).await.expect_err("differs").nfs_status(), Some(Nfs4Status::NotSame));
    assert_eq!(client.nverify(&hostname, now).await.expect_err("matches").nfs_status(), Some(Nfs4Status::Same));

    let (supported, granted) = client.access(&hostname, ACCESS4_READ | ACCESS4_LOOKUP).await.unwrap();
    assert_eq!((supported, granted), (ACCESS4_READ | ACCESS4_LOOKUP, ACCESS4_READ | ACCESS4_LOOKUP));
    server.assert_clean();
}

#[tokio::test]
async fn directories_are_listed_page_by_page() {
    let server = server();
    {
        let mut state = server.state();
        let many = state.fs.add_dir(ROOT, "many");
        for i in 0..150 {
            let _ = state.fs.add_file(many, &format!("f{i:03}"), b"x");
        }
        state.knobs.readdir_page = 40;
    }
    let client = direct(&server);
    let many = client.lookup_fh(&["many"]).await.unwrap();

    let names = client.list_dir(&many).await.unwrap();
    assert_eq!(names.len(), 150);
    assert_eq!((names[0].as_str(), names[149].as_str()), ("f000", "f149"));

    let entries = client.readdir_plus(&many).await.unwrap();
    assert_eq!(entries.len(), 150);
    let first = &entries[0];
    assert_eq!(first.name, "f000");
    assert_eq!(first.info.as_ref().and_then(|i| i.size), Some(1));
    // The entry's own handle comes with it: no LOOKUP needed.
    assert_eq!(first.fh.as_deref(), Some(client.lookup_from_fh(&many, &["f000"]).await.unwrap().as_slice()));

    assert!(client.list_dir(&client.lookup_fh(&["empty"]).await.unwrap()).await.unwrap().is_empty());
    let mut root = client.list_dir(&client.get_root_fh().await.unwrap()).await.unwrap();
    root.sort();
    assert_eq!(root, ["data", "empty", "etc", "link", "many"]);

    // Four pages of forty for each of the two listings.
    let readdirs = server.state().ops_seen().iter().filter(|ops| ops.contains(&"READDIR")).count();
    assert_eq!(readdirs, 4 + 4 + 1 + 1);
    server.assert_clean();
}

/// A listing as a shell shows it has `.` and `..`, which READDIR leaves out
/// (RFC 7530 sec. 16.24.4): the directory's own attributes and its parent
/// come in the COMPOUND that carries the first page.
#[tokio::test]
async fn a_directory_is_listed_with_itself_and_its_parent_in_one_compound() {
    let server = server();
    {
        let mut state = server.state();
        let many = state.fs.add_dir(ROOT, "many");
        for i in 0..100 {
            let _ = state.fs.add_file(many, &format!("f{i:03}"), b"x");
        }
        state.knobs.readdir_page = 40;
    }
    let client = direct(&server);
    let root = client.get_root_fh().await.unwrap();
    let many = client.lookup_fh(&["many"]).await.unwrap();
    let before = server.state().ops_seen().len();

    let listing = client.list_dir_around(&many, 524_288).await.unwrap();
    assert_eq!(listing.entries.len(), 100);
    assert_eq!((listing.entries[0].name.as_str(), listing.entries[99].name.as_str()), ("f000", "f099"));
    assert_eq!(listing.entries[0].fh.as_deref(), Some(client.lookup_from_fh(&many, &["f000"]).await.unwrap().as_slice()));
    assert_eq!(listing.this.as_ref().and_then(|info| info.ftype), Some(Nfs4FileType::Directory));
    let (parent, parent_info) = listing.parent.expect("the parent");
    assert_eq!(parent, root);
    assert_eq!(parent_info.and_then(|info| info.ftype), Some(Nfs4FileType::Directory));
    {
        let state = server.state();
        // Everything in the first COMPOUND, then the two pages that follow.
        let seen = &state.ops_seen()[before..before + 3];
        assert_eq!(seen[0], ["PUTFH", "GETATTR", "READDIR", "LOOKUPP", "GETFH", "GETATTR"]);
        assert_eq!((&seen[1], &seen[2]), (&vec!["PUTFH", "READDIR"], &vec!["PUTFH", "READDIR"]));
        // Every page was asked for at the caller's size.
        assert_eq!(state.readdir_maxcounts, [524_288; 3]);
    }

    // At the top of the namespace there is no parent: LOOKUPP fails, and
    // the listing before it in the COMPOUND stands.
    let top = client.list_dir_around(&root, 65_536).await.unwrap();
    assert!(top.parent.is_none());
    assert!(top.this.is_some());
    let mut names: Vec<&str> = top.entries.iter().map(|e| e.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["data", "empty", "etc", "link", "many"]);

    // What cannot be listed is an error, not an empty listing.
    let file = client.lookup_fh(&["etc", "hostname"]).await.unwrap();
    assert_eq!(client.list_dir_around(&file, 65_536).await.expect_err("not a directory").nfs_status(), Some(Nfs4Status::NotDir));
    server.assert_clean();
}

/// A server that finds the page too large for its reply is asked again at
/// the size every server takes.
#[tokio::test]
async fn a_page_the_server_finds_too_large_is_asked_for_again_smaller() {
    let server = server();
    server.state().knobs.failures.push(("OP_READDIR".to_owned(), Nfs4Status::RepTooBig.as_u32(), 1));
    let client = direct(&server);
    let root = client.get_root_fh().await.unwrap();
    let listing = client.list_dir_around(&root, 1 << 20).await.unwrap();
    assert_eq!(listing.entries.len(), 4);
    {
        let state = server.state();
        // The READDIR that was refused, then the one that was answered:
        // only that one reached the directory, at the default size.
        assert_eq!(state.ops_seen().iter().filter(|ops| ops.contains(&"READDIR")).count(), 2);
        assert_eq!(state.readdir_maxcounts, [nfs_v4::DEFAULT_DIR_PAGE]);
    }
    // Asked for at the default size, there is nothing smaller to try.
    server.state().knobs.failures.push(("OP_READDIR".to_owned(), Nfs4Status::RepTooBig.as_u32(), 1));
    assert_eq!(client.list_dir_around(&root, nfs_v4::DEFAULT_DIR_PAGE).await.expect_err("too big").nfs_status(), Some(Nfs4Status::RepTooBig));
    server.assert_clean();
}

#[tokio::test]
async fn names_are_created_renamed_linked_and_removed() {
    let server = server();
    let client = direct(&server);
    let root = client.get_root_fh().await.unwrap();

    let (dir, cinfo) = client.mkdir(&root, "work").await.unwrap();
    assert!(cinfo.atomic && cinfo.after > cinfo.before, "the directory changed: {cinfo:?}");
    assert_eq!(client.getattr(&dir).await.unwrap().ftype, Some(Nfs4FileType::Directory));
    assert_eq!(client.mkdir(&root, "work").await.expect_err("already there").nfs_status(), Some(Nfs4Status::Exist));

    let (link, _) = client.symlink(&dir, "to-motd", "/etc/motd").await.unwrap();
    assert_eq!(client.readlink(&link).await.unwrap(), "/etc/motd");
    assert_eq!(client.readlink(&dir).await.expect_err("not a symlink").nfs_status(), Some(Nfs4Status::Inval));

    // A FIFO and a character device, with a mode given at creation.
    let (fifo, _) = client.create(&dir, "pipe", CreateType4::Fifo, Fattr4::from_attrs([Attr4::Mode(0o600)]).unwrap()).await.unwrap();
    let info = client.getattr(&fifo).await.unwrap();
    assert_eq!((info.ftype, info.mode), (Some(Nfs4FileType::Fifo), Some(0o600)));
    let (tty, _) = client.create(&dir, "tty", CreateType4::Chr { specdata1: 4, specdata2: 64 }, Fattr4::default()).await.unwrap();
    assert_eq!(client.getattr(&tty).await.unwrap().rawdev, Some((4, 64)));

    // A second name for a file, in another directory.
    let motd = client.lookup_fh(&["etc", "motd"]).await.unwrap();
    let _cinfo = client.link(&motd, &dir, "motd-again").await.unwrap();
    assert_eq!(client.lookup_from_fh(&dir, &["motd-again"]).await.unwrap(), motd);
    assert_eq!(client.getattr(&motd).await.unwrap().numlinks, Some(2));

    let etc = client.lookup_fh(&["etc"]).await.unwrap();
    let (source, target) = client.rename(&dir, "motd-again", &etc, "motd.bak").await.unwrap();
    assert!(source.after > source.before && target.after > target.before);
    assert!(client.lookup(&dir, "motd-again").await.expect_err("renamed away").is_not_found());
    assert_eq!(client.lookup_from_fh(&etc, &["motd.bak"]).await.unwrap(), motd);

    assert_eq!(client.remove(&root, "work").await.expect_err("not empty").nfs_status(), Some(Nfs4Status::NotEmpty));
    for name in ["to-motd", "pipe", "tty"] {
        let _cinfo = client.remove(&dir, name).await.unwrap();
    }
    let _cinfo = client.remove(&root, "work").await.unwrap();
    assert!(client.remove(&root, "work").await.expect_err("gone").is_not_found());
    assert!(client.getattr(&dir).await.expect_err("the handle outlived the directory").is_stale());
    server.assert_clean();
}

/// A name no UTF-8 string spells: `caf`, Latin-1 e-acute, and 0xFF, which
/// UTF-8 never uses.
const NOT_UTF8: &[u8] = b"caf\xe9\xff";
/// [`NOT_UTF8`] as it is shown: each invalid byte replaced by U+FFFD.
const NOT_UTF8_SHOWN: &str = "caf\u{fffd}\u{fffd}";
/// A second such name, for RENAME and LINK.
const ALSO_NOT_UTF8: &[u8] = b"\xff\xfe.txt";
/// A link target that is not UTF-8, and how it is shown.
const TARGET_NOT_UTF8: &[u8] = b"/tmp/\xe9\xff";
const TARGET_NOT_UTF8_SHOWN: &str = "/tmp/\u{fffd}\u{fffd}";

/// A server that keeps names as uninterpreted bytes (RFC 7530 sec. 12.3)
/// holds a name that is not UTF-8 like any other and matches it octet by
/// octet (sec. 12.8). The client must send such a name as given and hand
/// one back as listed: a file is created, listed, looked up, opened, linked,
/// renamed and removed by its bytes, and the name shown in its place names
/// nothing.
#[tokio::test]
async fn a_name_that_is_not_utf8_is_used_byte_for_byte() {
    let server = server();
    let client = direct(&server);
    let root = client.get_root_fh().await.unwrap();
    let (dir, _) = client.mkdir(&root, "bytes").await.unwrap();
    let owner = client.establish("bytes-client", "0.0.0.0.0.0").await.unwrap();

    // Create: the server stores the name as the bytes sent, not as text
    // made from them.
    let (new, _info) = client.open(&owner, &dir, OpenRequest::create_new(NOT_UTF8, Fattr4::default())).await.unwrap();
    let _written = client.write_via_open(&new, 0, StableHow4::FileSync, b"payload").await.unwrap();
    client.close_file(&owner, &new).await.unwrap();
    assert_eq!(server.file(&[b"bytes".as_slice(), NOT_UTF8]), b"payload");
    assert_eq!(server.resolve(&["bytes", NOT_UTF8_SHOWN]), None, "the name was not replaced on the way out");

    // List: `raw_name` is the bytes, `name` the form for display.
    let entries = client.readdir_plus(&dir).await.unwrap();
    let [entry] = entries.as_slice() else { panic!("one entry, got {entries:?}") };
    assert_eq!(entry.raw_name, NOT_UTF8);
    assert_eq!(entry.name, NOT_UTF8_SHOWN);
    assert_eq!(entry.fh.as_deref(), Some(new.fh.as_slice()));
    assert_eq!(client.list_dir_raw(&dir).await.unwrap(), [NOT_UTF8]);
    assert_eq!(client.list_dir(&dir).await.unwrap(), [NOT_UTF8_SHOWN]);
    let (page, _verifier, eof) = client.readdir(&dir, 0, [0; 8], 4096, 65_536, AttrRequest::empty()).await.unwrap();
    assert_eq!((page.len(), page[0].name.as_slice(), eof), (1, NOT_UTF8, true));

    // Look up: the listed bytes find the file, alone or in a path. The
    // name as shown is a different name, and no file has it.
    let (found, info) = client.lookup(&dir, &entry.raw_name).await.unwrap();
    assert_eq!((found.as_slice(), info.size), (new.fh.as_slice(), Some(7)));
    assert_eq!(client.lookup_from_fh(&dir, &[NOT_UTF8]).await.unwrap(), found);
    assert_eq!(client.lookup_fh(&[b"bytes".as_slice(), NOT_UTF8]).await.unwrap(), found);
    assert!(client.lookup(&dir, &entry.name).await.expect_err("the name as shown").is_not_found());
    assert!(!client.secinfo(&dir, NOT_UTF8).await.unwrap().is_empty());
    assert!(client.secinfo(&dir, NOT_UTF8_SHOWN).await.expect_err("the name as shown").is_not_found());

    // Open by name, through the whole-file helpers.
    assert_eq!(client.read_file(&owner, &dir, NOT_UTF8).await.unwrap().0, b"payload");
    let info = client.write_file(&owner, &dir, NOT_UTF8, b"rewritten").await.unwrap();
    assert_eq!(info.size, Some(9));
    assert!(client.open_read(&owner, &dir, NOT_UTF8_SHOWN).await.expect_err("the name as shown").is_not_found());

    // A second name for the file, then the first renamed away.
    let _cinfo = client.link(&found, &dir, ALSO_NOT_UTF8).await.unwrap();
    assert_eq!(client.lookup_from_fh(&dir, &[ALSO_NOT_UTF8]).await.unwrap(), found);
    let _cinfo = client.remove(&dir, ALSO_NOT_UTF8).await.unwrap();
    let (source, target) = client.rename(&dir, NOT_UTF8, &dir, ALSO_NOT_UTF8).await.unwrap();
    assert!(source.after > source.before && target.after > target.before);
    assert!(client.lookup(&dir, NOT_UTF8).await.expect_err("renamed away").is_not_found());
    assert_eq!(client.list_dir_raw(&dir).await.unwrap(), [ALSO_NOT_UTF8]);
    assert_eq!(server.file(&[b"bytes".as_slice(), ALSO_NOT_UTF8]), b"rewritten");

    // Remove: by the bytes, and only by them.
    assert!(client.remove(&dir, "\u{fffd}\u{fffd}.txt").await.expect_err("the name as shown").is_not_found());
    let _cinfo = client.remove(&dir, ALSO_NOT_UTF8).await.unwrap();
    assert!(client.list_dir_raw(&dir).await.unwrap().is_empty());
    assert_eq!(server.resolve(&[b"bytes".as_slice(), ALSO_NOT_UTF8]), None);
    server.assert_clean();
}

/// A link's contents are opaque to the server and need not be UTF-8
/// (RFC 7530 sec. 12.4): a target comes back as the bytes it was given,
/// whether the client made the link or found it.
#[tokio::test]
async fn a_link_target_that_is_not_utf8_is_read_byte_for_byte() {
    let server = server();
    {
        let mut state = server.state();
        let _ = state.fs.add(ROOT, "found", crate::mock::Kind::Symlink(TARGET_NOT_UTF8.to_vec()), 0o777);
    }
    let client = direct(&server);
    let root = client.get_root_fh().await.unwrap();

    // One the server already had.
    let found = client.lookup_fh(&["found"]).await.unwrap();
    assert_eq!(client.readlink_raw(&found).await.unwrap(), TARGET_NOT_UTF8);
    assert_eq!(client.readlink(&found).await.unwrap(), TARGET_NOT_UTF8_SHOWN);

    // One the client makes, under a name that is not UTF-8 either.
    let (made, _) = client.symlink(&root, NOT_UTF8, TARGET_NOT_UTF8).await.unwrap();
    assert_eq!(client.getattr(&made).await.unwrap().ftype, Some(Nfs4FileType::Symlink));
    assert_eq!(client.readlink_raw(&made).await.unwrap(), TARGET_NOT_UTF8);
    assert_eq!(client.readlink(&made).await.unwrap(), TARGET_NOT_UTF8_SHOWN);
    {
        let state = server.state();
        let node = state.fs.node(state.fs.resolve(&[NOT_UTF8]).expect("the link, by its bytes")).expect("a node");
        assert!(matches!(&node.kind, crate::mock::Kind::Symlink(target) if target == TARGET_NOT_UTF8), "{:?}", node.kind);
    }

    // A target that is text still reads as text.
    assert_eq!(client.readlink(&client.lookup_fh(&["link"]).await.unwrap()).await.unwrap(), "/etc/hostname");
    let _cinfo = client.remove(&root, NOT_UTF8).await.unwrap();
    server.assert_clean();
}

#[tokio::test]
async fn files_are_read_without_an_open() {
    let server = server();
    server.state().knobs.max_read = 30_000;
    let client = direct(&server);
    let big = client.lookup_fh(&["data", "big"]).await.unwrap();

    // A read the server cuts short is short, not the end.
    let (data, eof) = client.read_chunk(&big, 0, 65_536).await.unwrap();
    assert_eq!((data.len(), eof), (30_000, false));
    assert_eq!(data, pattern(30_000));
    let (tail, eof) = client.read_chunk(&big, 199_990, 4096).await.unwrap();
    assert_eq!((tail.as_slice(), eof), (&pattern(200_000)[199_990..], true));
    assert_eq!(client.read_chunk(&big, 500_000, 10).await.unwrap(), (Vec::new(), true));

    let etc = client.lookup_fh(&["etc"]).await.unwrap();
    assert_eq!(client.read_chunk(&etc, 0, 10).await.expect_err("a directory").nfs_status(), Some(Nfs4Status::IsDir));
    server.assert_clean();
}

#[tokio::test]
async fn an_open_is_confirmed_once_per_owner_and_the_sequence_kept() {
    let server = server();
    let client = direct(&server);
    let owner = client.establish("v40-client", "0.0.0.0.0.0").await.unwrap();
    assert!(owner.is_confirmed() && !owner.is_sessioned());
    assert_eq!(client.renew(&owner).await.unwrap(), 0);
    let etc = client.lookup_fh(&["etc"]).await.unwrap();

    // The server has not seen the owner: OPEN, then OPEN_CONFIRM.
    let (first, info) = client.open_read(&owner, &etc, "hostname").await.unwrap();
    assert_eq!(info.size, Some(9));
    assert!(first.confirmed);
    assert_eq!(owner.current_seqid(), 3);
    // It has now: the second open needs no confirmation.
    let (second, _) = client.open_read(&owner, &etc, "motd").await.unwrap();
    assert_eq!(owner.current_seqid(), 4);

    assert_eq!(client.read_via_open(&first, 0, 100).await.unwrap(), (b"mockhost\n".to_vec(), true));
    // A failure that spends no seqid, then one that does: the sequence the
    // client keeps must still be the server's.
    assert!(client.open_read(&owner, b"bogus", "x").await.is_err());
    assert_eq!(owner.current_seqid(), 4, "PUTFH failed: OPEN never ran");
    assert!(client.open_read(&owner, &etc, "nothing").await.expect_err("no such file").is_not_found());
    assert_eq!(owner.current_seqid(), 5, "NFS4ERR_NOENT spends the seqid");

    client.close_file(&owner, &first).await.unwrap();
    client.close_file(&owner, &second).await.unwrap();
    assert_eq!(owner.current_seqid(), 7);
    assert_eq!(server.state().count_states(opens), 0);
    // A closed open cannot be read through.
    assert_eq!(client.read_via_open(&first, 0, 1).await.expect_err("closed").nfs_status(), Some(Nfs4Status::BadStateid));

    let confirms = server.state().ops_seen().iter().filter(|ops| ops.contains(&"OPEN_CONFIRM")).count();
    assert_eq!(confirms, 1);
    server.assert_clean();
}

#[tokio::test]
async fn files_are_created_written_and_read_whole() {
    let server = server();
    {
        let mut state = server.state();
        state.knobs.max_write = 10_000;
        state.knobs.max_read = 25_000;
    }
    let client = direct(&server);
    let owner = client.establish("v40-client", "0.0.0.0.0.0").await.unwrap();
    let data_dir = client.lookup_fh(&["data"]).await.unwrap();

    // Create, with a mode; a second guarded create of the same name fails.
    let (new, info) = client.open(&owner, &data_dir, OpenRequest::create_new("out", Fattr4::from_attrs([Attr4::Mode(0o640)]).unwrap())).await.unwrap();
    assert_eq!((info.size, info.mode), (Some(0), Some(0o640)));
    let err = client.open(&owner, &data_dir, OpenRequest::create_new("out", Fattr4::default())).await.expect_err("exists");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::Exist));
    // An unchecked create of an existing file opens it, and truncates it
    // when a size of zero is among the attributes.
    let (count, committed, _verf) = client.write_via_open(&new, 0, StableHow4::Unstable, b"scratch").await.unwrap();
    assert_eq!((count, committed), (7, StableHow4::Unstable));
    let verf = client.commit(&new.fh, 0, 0).await.unwrap();
    assert_eq!(&verf, b"wrverf01");
    let (again, info) = client.open(&owner, &data_dir, OpenRequest::create("out", Fattr4::from_attrs([Attr4::Size(0)]).unwrap())).await.unwrap();
    assert_eq!((info.size, again.fh.as_slice()), (Some(0), new.fh.as_slice()));
    client.close_file(&owner, &again).await.unwrap();

    // The whole-file helpers: writes the server takes 10,000 bytes at a
    // time, reads it returns 25,000 at a time.
    let payload = pattern(123_457);
    let info = client.write_file(&owner, &data_dir, "out", &payload).await.unwrap();
    assert_eq!(info.size, Some(123_457));
    let (back, info) = client.read_file(&owner, &data_dir, "out").await.unwrap();
    assert_eq!(back, payload);
    assert_eq!(info.size, Some(123_457));
    {
        // One guard at a time: the state's lock is not reentrant.
        let state = server.state();
        assert_eq!(state.fs.data(state.fs.resolve(&["data", "out"]).unwrap()), payload);
        assert_eq!(state.count_states(opens), 0, "the helpers close what they open");
    }

    // An exclusive create is repeatable with its verifier and exclusive
    // against everyone else.
    let request = OpenRequest::create_exclusive("only");
    let (only, _) = client.open(&owner, &data_dir, request.clone()).await.unwrap();
    client.close_file(&owner, &only).await.unwrap();
    let (retry, _) = client.open(&owner, &data_dir, request).await.unwrap();
    assert_eq!(retry.fh, only.fh, "the same verifier opens the file it created");
    client.close_file(&owner, &retry).await.unwrap();
    let err = client.open(&owner, &data_dir, OpenRequest::create_exclusive("only")).await.expect_err("another verifier");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::Exist));

    // Writing through an open made for reading is refused.
    let (reader, _) = client.open_read(&owner, &data_dir, "out").await.unwrap();
    let err = client.write_via_open(&reader, 0, StableHow4::FileSync, b"no").await.expect_err("read-only open");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::Openmode));
    client.close_file(&owner, &reader).await.unwrap();
    server.assert_clean();
}

#[tokio::test]
async fn share_reservations_and_downgrade() {
    let server = server();
    let (alice_conn, bob_conn) = (direct(&server), direct(&server));
    let alice = alice_conn.establish("alice", "0.0.0.0.0.0").await.unwrap();
    let bob = bob_conn.establish("bob", "0.0.0.0.0.0").await.unwrap();
    let etc = alice_conn.lookup_fh(&["etc"]).await.unwrap();

    // Alice opens for reading and writing, denying other writers.
    let (mut held, _) = alice_conn.open(&alice, &etc, OpenRequest::read_write("motd").deny(OPEN4_SHARE_DENY_WRITE)).await.unwrap();
    assert_eq!((held.share_access, held.share_deny), (OPEN4_SHARE_ACCESS_BOTH, OPEN4_SHARE_DENY_WRITE));
    let err = bob_conn.open_write(&bob, &etc, "motd").await.expect_err("writers are denied");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::ShareDenied));
    let (bob_read, _) = bob_conn.open_read(&bob, &etc, "motd").await.unwrap();

    // Giving up write access is allowed; asking for what was never held is
    // not.
    let stateid = alice_conn.open_downgrade(&alice, &mut held, OPEN4_SHARE_ACCESS_READ, 0).await.unwrap();
    assert_eq!((held.stateid, held.share_access, held.share_deny), (stateid, OPEN4_SHARE_ACCESS_READ, 0));
    let err = alice_conn.open_downgrade(&alice, &mut held, OPEN4_SHARE_ACCESS_BOTH, 0).await.expect_err("an upgrade");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::Inval));
    // With the deny gone, Bob can write.
    let (bob_write, _) = bob_conn.open_write(&bob, &etc, "motd").await.unwrap();
    assert_eq!(bob_write.stateid.other, bob_read.stateid.other, "one open per owner and file: the second upgraded the first");

    alice_conn.close_file(&alice, &held).await.unwrap();
    bob_conn.close_file(&bob, &bob_write).await.unwrap();
    assert_eq!(server.state().count_states(opens), 0);
    server.assert_clean();
}

#[tokio::test]
async fn byte_range_locks_conflict_between_owners() {
    let server = server();
    let (alice_conn, bob_conn) = (direct(&server), direct(&server));
    let alice = alice_conn.establish("alice", "0.0.0.0.0.0").await.unwrap();
    let bob = bob_conn.establish("bob", "0.0.0.0.0.0").await.unwrap();
    let etc = alice_conn.lookup_fh(&["etc"]).await.unwrap();
    let (a_open, _) = alice_conn.open_rw(&alice, &etc, "motd").await.unwrap();
    let (b_open, _) = bob_conn.open_rw(&bob, &etc, "motd").await.unwrap();

    // Alice write-locks bytes 0..100, then 200..300 under the same owner.
    let mut a_lock = alice_conn.lock(&alice, &a_open, LockType4::WriteLt, 0, 100).await.unwrap();
    let _stateid = alice_conn.lock_more(&a_open.fh, &mut a_lock, LockType4::WriteLt, 200, 100).await.unwrap();
    assert_eq!(a_lock.ranges.len(), 2);

    // Bob is refused where they overlap, and told by whom.
    let err = bob_conn.lock(&bob, &b_open, LockType4::ReadLt, 50, 10).await.expect_err("overlaps Alice's lock");
    let Nfs4Error::Denied(held) = err else { panic!("expected the conflicting lock, got {err:?}") };
    assert_eq!((held.offset, held.length, held.locktype), (0, 100, LockType4::WriteLt));
    assert_eq!(held.owner.owner, a_lock.lock_owner.owner);
    let probe = bob_conn.test_lock(&b_open.fh, &bob.lock_owner("bob"), LockType4::WriteLt, 250, 1).await.unwrap().expect("still Alice's");
    assert_eq!((probe.offset, probe.length), (200, 100));
    assert_eq!(bob_conn.test_lock(&b_open.fh, &bob.lock_owner("bob"), LockType4::WriteLt, 100, 100).await.unwrap(), None, "the gap is free");
    // Alice's own locks are not in her way, asked as the owner that holds them.
    assert_eq!(alice_conn.test_lock(&a_open.fh, &a_lock.lock_owner, LockType4::WriteLt, 0, 300).await.unwrap(), None);
    assert!(alice_conn.test_lock(&a_open.fh, &alice.lock_owner("another"), LockType4::WriteLt, 0, 300).await.unwrap().is_some(), "another of her owners is refused");
    // And granted where they do not.
    let mut b_lock = bob_conn.lock(&bob, &b_open, LockType4::WriteLt, 100, 100).await.unwrap();

    // Once Alice lets go, the range is Bob's to take.
    let _stateid = alice_conn.unlock(&a_open.fh, &mut a_lock, LockType4::WriteLt, 0, 100).await.unwrap();
    assert_eq!(a_lock.ranges.len(), 1);
    let _stateid = bob_conn.lock_more(&b_open.fh, &mut b_lock, LockType4::WriteLt, 0, 100).await.unwrap();

    // A lock-owner with locks cannot be released; one without can.
    let err = alice_conn.release_lockowner(a_lock.lock_owner.clone()).await.expect_err("still holds 200..300");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::LocksHeld));
    let _stateid = alice_conn.unlock(&a_open.fh, &mut a_lock, LockType4::WriteLt, 200, 100).await.unwrap();
    alice_conn.release_lockowner(a_lock.lock_owner.clone()).await.unwrap();

    // Closing the open drops the locks taken under it.
    bob_conn.close_file(&bob, &b_open).await.unwrap();
    alice_conn.close_file(&alice, &a_open).await.unwrap();
    let state = server.state();
    assert_eq!((state.count_states(opens), state.count_states(locks)), (0, 0));
    drop(state);
    server.assert_clean();
}

#[tokio::test]
async fn security_flavors_are_listed() {
    let server = server();
    let client = direct(&server);
    let root = client.get_root_fh().await.unwrap();
    let flavors = client.secinfo(&root, "etc").await.unwrap();
    assert_eq!(flavors.len(), 2);
    assert_eq!(flavors[0].flavor, 1, "AUTH_SYS");
    assert_eq!(flavors[1].flavor, 6, "RPCSEC_GSS");
    assert!(client.secinfo(&root, "nothing").await.expect_err("no such name").is_not_found());
    server.assert_clean();
}

/// A server restart: the client ID is stale, and after establishing again
/// the opens are reclaimed during the grace period.
#[tokio::test]
async fn state_is_reclaimed_after_a_server_restart() {
    let server = server();
    let client = direct(&server);
    let owner = client.establish("v40-client", "0.0.0.0.0.0").await.unwrap();
    let etc = client.lookup_fh(&["etc"]).await.unwrap();
    let (open, _) = client.open_rw(&owner, &etc, "motd").await.unwrap();
    let lock = client.lock(&owner, &open, LockType4::WriteLt, 0, 10).await.unwrap();

    server.state().restart();
    let err = client.renew(&owner).await.expect_err("the server forgot the client");
    assert!(err.is_stale_clientid(), "{err:?}");
    assert_eq!(client.read_via_open(&open, 0, 1).await.expect_err("and its opens").nfs_status(), Some(Nfs4Status::BadStateid));

    let owner = client.re_establish("v40-client", "0.0.0.0.0.0").await.unwrap();
    // New opens wait for the grace period to end; reclaims do not.
    assert!(client.open_read(&owner, &etc, "hostname").await.expect_err("in grace").is_grace());
    let reopened = client.reclaim_open(&owner, &open).await.unwrap();
    assert_eq!((reopened.share_access, reopened.fh.as_slice()), (open.share_access, open.fh.as_slice()), "what was held is what is claimed");
    let relocked = client.reclaim_lock(&owner, &reopened, LockType4::WriteLt, lock.ranges[0].offset, lock.ranges[0].length).await.unwrap();
    assert_eq!(relocked.ranges.len(), 1);
    assert_eq!(client.read_via_open(&reopened, 0, 100).await.unwrap().0, b"welcome\n");

    server.state().knobs.grace = false;
    let err = client.reclaim_open(&owner, &open).await.expect_err("grace is over");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::NoGrace));
    let (fresh, _) = client.open_read(&owner, &etc, "hostname").await.unwrap();
    client.close_file(&owner, &fresh).await.unwrap();
    server.assert_clean();
}

/// What a server answers a client that sends what it should not: the
/// library passes it through as a status, for callers that probe.
#[tokio::test]
async fn out_of_place_operations_come_back_as_statuses() {
    let server = server();
    let client = direct(&server);

    // A minor version the server does not speak: no results at all.
    let res = client.compound_raw(7, vec![ArgOp::Putrootfh]).await.unwrap();
    assert_eq!((res.nfs_status(), res.results.len()), (Nfs4Status::MinorVersMismatch, 0));
    // An NFSv4.1 operation in an NFSv4.0 COMPOUND is illegal there.
    let res = client.compound(vec![ArgOp::Putrootfh, ArgOp::ReclaimComplete { one_fs: false }]).await.unwrap();
    assert_eq!(res.nfs_status(), Nfs4Status::OpIllegal);
    assert_eq!(res.results[1].op_code, nfs_v4::ops::OP_ILLEGAL);
    // NFSv4.1 without a session.
    let res = client.compound_raw(1, vec![ArgOp::Putrootfh, ArgOp::Getfh]).await.unwrap();
    assert_eq!(res.nfs_status(), Nfs4Status::OpNotInSession);
    // An operation that needs a filehandle, with none set.
    let res = client.compound(vec![ArgOp::Getfh]).await.unwrap();
    assert_eq!(res.nfs_status(), Nfs4Status::NoFilehandle);
    // RESTOREFH with nothing saved.
    let res = client.compound(vec![ArgOp::Putrootfh, ArgOp::Restorefh]).await.unwrap();
    assert_eq!(res.nfs_status(), Nfs4Status::RestoreFh);
    server.assert_clean();
}
