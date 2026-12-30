//! The client end to end, against the in-process server.
//!
//! These are the behaviours RFC 1813 leaves to the client: paging a
//! directory with the cookie and its verifier, falling back when a server has
//! no READDIRPLUS, starting over after a stale cookie, looping over short
//! reads, noticing short writes and a changed write verifier, and telling the
//! three ways of creating a file apart. Every request made here is also
//! checked by the server against the RFC's XDR before it is served.

use nfs_v3::wire::{MKNOD3args, Nfs3Option, cookieverf3, diropargs3, filename3, ftype3, mknoddata3, nfs_fh3, sattr3, stable_how};
use nfs_v3::{FileHandle, FileType, FillStats, Nfs3Client, Nfs3Error, Nfs3Fault, NfsTime, PathConf, SpecialFile, WriteStable, access};
use onc_xdr::Opaque;

use crate::server::{Behaviour, Fault, ROOT, ROOT_FSID, Server, expect_ok};

type Client = Nfs3Client<Server>;

fn client(behaviour: Behaviour) -> Client {
    Nfs3Client::new(Server::new(behaviour))
}

fn root() -> FileHandle {
    FileHandle::from_bytes(&ROOT)
}

fn mode(mode: u32) -> sattr3 {
    sattr3 { mode: Nfs3Option::Some(mode), ..sattr3::default() }
}

/// `count` files named `f00`, `f01`, ... in the root.
async fn populate(c: &Client, count: usize) {
    for i in 0..count {
        c.create_file(&root(), &format!("f{i:02}"), mode(0o644)).await.expect("create");
    }
    c.transport().clear_calls();
}

fn status<T: std::fmt::Debug>(res: Result<T, Nfs3Fault<Fault>>) -> Nfs3Error {
    res.expect_err("a refusal").status().expect("a status, not a transport failure")
}

// ---------------------------------------------------------------------------
// Directories
// ---------------------------------------------------------------------------

/// A listing is paged with the last entry's cookie and the verifier of the
/// page before (RFC 1813 sec. 3.3.17). The server refuses any other
/// verifier, so the listing completing is the proof.
#[tokio::test]
async fn a_directory_is_listed_across_pages() {
    let c = client(Behaviour { page: 3, ..Behaviour::default() });
    populate(&c, 10).await;
    let listing = c.list_dir_capped(&root(), 100).await.expect("list");
    assert!(!listing.truncated);
    let names: Vec<&str> = listing.value.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, [".", "..", "f00", "f01", "f02", "f03", "f04", "f05", "f06", "f07", "f08", "f09"]);
    // Twelve entries, three to a page: four READDIRPLUS calls and no other.
    assert_eq!(c.transport().calls(), [17, 17, 17, 17]);
    let f03 = &listing.value[5];
    assert_eq!(f03.attrs.expect("attributes").file_type, FileType::Regular);
    assert_eq!(f03.attrs.expect("attributes").fileid, f03.fileid);
    // The handle in the listing is the one LOOKUP gives.
    let (looked_up, _) = c.resolve(&root(), "f03").await.expect("lookup");
    assert_eq!(f03.handle.as_ref(), Some(&looked_up));
}

/// The reply size asked for per page is the client's setting: `maxcount`
/// of READDIRPLUS with an eighth of it as `dircount`, and `count` of READDIR
/// (RFC 1813 sec. 3.3.17 and 3.3.16). A page is a round trip, so a caller
/// that knows the server's `dtpref` asks for that.
#[tokio::test]
async fn a_page_is_asked_for_at_the_clients_size() {
    let c = client(Behaviour::default());
    assert_eq!(c.dir_page_size(), nfs_v3::DEFAULT_DIR_PAGE);
    let _ = c.list_dir_capped(&root(), 100).await.expect("list");
    assert_eq!(c.transport().page_sizes(), [(8192, 65_536)]);

    // A server without READDIRPLUS is asked for the same size by READDIR.
    let c = client(Behaviour { readdirplus: false, ..Behaviour::default() }).with_dir_page_size(524_288);
    assert_eq!(c.dir_page_size(), 524_288);
    let _ = c.list_dir_capped(&root(), 100).await.expect("list");
    assert_eq!(c.transport().page_sizes(), [(65_536, 524_288), (0, 524_288)]);
    let _ = c.list_names_page(&root(), 0, cookieverf3::default()).await.expect("page");
    assert_eq!(c.transport().page_sizes().last(), Some(&(0, 524_288)));
}

/// One page, by hand: the cookie and verifier it returns continue it.
#[tokio::test]
async fn a_page_returns_what_continues_it() {
    let c = client(Behaviour { page: 2, ..Behaviour::default() });
    populate(&c, 3).await;
    let first = c.list_dir_page(&root(), 0, cookieverf3::default()).await.expect("page");
    assert_eq!(first.entries.len(), 2);
    assert!(!first.eof);
    assert_eq!(first.cookie, first.entries[1].cookie);
    assert_ne!(first.cookieverf, cookieverf3::default());
    let second = c.list_dir_page(&root(), first.cookie, first.cookieverf).await.expect("page");
    assert_eq!(second.entries[0].name, "f00");
    // A verifier that is not the server's is refused.
    assert_eq!(status(c.list_dir_page(&root(), first.cookie, cookieverf3([9; 8])).await), Nfs3Error::BadCookie);
}

/// The cap bounds the listing and says whether it cut anything off.
#[tokio::test]
async fn a_capped_listing_says_it_was_cut() {
    let c = client(Behaviour { page: 4, ..Behaviour::default() });
    populate(&c, 10).await;
    let cut = c.list_dir_capped(&root(), 5).await.expect("list");
    assert_eq!(cut.value.len(), 5);
    assert!(cut.truncated);
    let exact = c.list_dir_capped(&root(), 12).await.expect("list");
    assert_eq!(exact.value.len(), 12);
    assert!(!exact.truncated);
    assert_eq!(c.list_dir(&root(), 5).await.expect("list").len(), 5);
}

/// A server without READDIRPLUS answers it NFS3ERR_NOTSUPP, which RFC 1813
/// sec. 3.3.17 lists for READDIRPLUS and sec. 3.3.16 does not list for
/// READDIR. The listing is then made with READDIR.
#[tokio::test]
async fn a_server_without_readdirplus_is_listed_with_readdir() {
    let c = client(Behaviour { readdirplus: false, page: 4, ..Behaviour::default() });
    populate(&c, 5).await;
    assert_eq!(status(c.list_dir_page(&root(), 0, cookieverf3::default()).await), Nfs3Error::NotSupp);
    c.transport().clear_calls();

    let listing = c.list_dir_capped(&root(), 100).await.expect("list");
    assert!(!listing.truncated);
    assert_eq!(listing.value.len(), 7);
    // One refused READDIRPLUS, then READDIR to the end.
    assert_eq!(c.transport().calls(), [17, 16, 16]);
    // READDIR gives names and file IDs, nothing else.
    for entry in &listing.value {
        assert!(entry.attrs.is_none() && entry.handle.is_none(), "{entry:?}");
        assert_ne!(entry.fileid, 0);
    }
    assert_eq!(listing.value[2].name, "f00");

    let page = c.list_names_page(&root(), 0, cookieverf3::default()).await.expect("page");
    assert_eq!(page.entries.len(), 4);
    assert!(!page.eof);
    assert_eq!(page.cookie, page.entries[3].cookie);
}

/// READDIRPLUS may leave the attributes and the handle out of any entry.
#[tokio::test]
async fn readdirplus_entries_may_come_bare() {
    let c = client(Behaviour { plus_details: false, ..Behaviour::default() });
    populate(&c, 2).await;
    let listing = c.list_dir(&root(), 100).await.expect("list");
    assert_eq!(listing.len(), 4);
    assert!(listing.iter().all(|e| e.attrs.is_none() && e.handle.is_none()));
}

/// When the directory changes between pages the server rejects the cookie
/// (RFC 1813 sec. 3.3.16). The listing starts over once; a server that keeps
/// rejecting gets its error passed on instead of a loop.
#[tokio::test]
async fn a_stale_cookie_restarts_the_listing_once() {
    let c = client(Behaviour { page: 3, bad_cookies: 1, ..Behaviour::default() });
    populate(&c, 6).await;
    let listing = c.list_dir_capped(&root(), 100).await.expect("list");
    assert_eq!(listing.value.len(), 8, "no entry twice and none missing after the restart");
    assert!(!listing.truncated);
    // A page, the refused second page, then the whole listing again.
    assert_eq!(c.transport().calls(), [17, 17, 17, 17, 17]);

    let c = client(Behaviour { page: 3, bad_cookies: 2, ..Behaviour::default() });
    populate(&c, 6).await;
    assert_eq!(status(c.list_dir_capped(&root(), 100).await), Nfs3Error::BadCookie);
}

/// A listing is completed with one LOOKUP for each entry that came without
/// attributes or a handle, and with none for the entries that came whole.
#[tokio::test]
async fn bare_entries_are_completed_by_lookup() {
    let c = client(Behaviour { plus_details: false, page: 10, ..Behaviour::default() });
    populate(&c, 3).await;
    let listing = c.list_dir_filled(&root(), 100, usize::MAX).await.expect("list");
    assert!(!listing.by_readdir && !listing.truncated);
    assert_eq!(listing.fill, FillStats { bare: 3, filled: 3, refused: 0, over_limit: 0 });
    // One READDIRPLUS, a GETATTR for `.`, a LOOKUP for each file, and
    // nothing for `..`.
    assert_eq!(c.transport().calls(), [17, 1, 3, 3, 3]);
    for entry in listing.entries.iter().filter(|e| e.name != "." && e.name != "..") {
        let (looked_up, _) = c.resolve(&root(), &entry.raw_name).await.expect("lookup");
        assert_eq!(entry.handle.as_ref(), Some(&looked_up), "{}", entry.name);
        assert_eq!(entry.attrs.expect("attributes").fileid, entry.fileid);
    }
    // `.` is the directory itself; `..` stays as the server sent it.
    let dot = listing.entries.iter().find(|e| e.name == ".").expect("the entry");
    assert_eq!((dot.handle.as_ref(), dot.attrs.map(|a| a.file_type)), (Some(&root()), Some(FileType::Directory)));
    let dotdot = listing.entries.iter().find(|e| e.name == "..").expect("the entry");
    assert!(dotdot.attrs.is_none() && dotdot.handle.is_none());

    // A server that sends every entry whole costs nothing more.
    let c = client(Behaviour { page: 10, ..Behaviour::default() });
    populate(&c, 3).await;
    let listing = c.list_dir_filled(&root(), 100, usize::MAX).await.expect("list");
    assert_eq!(listing.fill, FillStats::default());
    assert_eq!(c.transport().calls(), [17]);
}

/// The Linux server sends an entry that is a mount point bare. Its LOOKUP
/// answers with the root of the file system mounted there, which is what
/// shows that the export reaches into another file system.
#[tokio::test]
async fn a_mount_point_is_seen_through_lookup() {
    let c = client(Behaviour { mount_point: Some("mnt"), page: 10, ..Behaviour::default() });
    c.create_dir(&root(), "plain", mode(0o755)).await.expect("mkdir");
    c.create_dir(&root(), "mnt", mode(0o755)).await.expect("mkdir");
    c.transport().clear_calls();

    let bare = c.list_dir(&root(), 100).await.expect("list");
    let mnt = bare.iter().find(|e| e.name == "mnt").expect("the entry");
    assert!(mnt.attrs.is_none() && mnt.handle.is_none(), "READDIRPLUS says nothing about a mount point");
    assert!(bare.iter().find(|e| e.name == "plain").expect("the entry").attrs.is_some());
    c.transport().clear_calls();

    let listing = c.list_dir_filled(&root(), 100, usize::MAX).await.expect("list");
    assert_eq!(listing.fill, FillStats { bare: 1, filled: 1, refused: 0, over_limit: 0 });
    assert_eq!(c.transport().calls(), [17, 3]);
    let fsid = |name: &str| listing.entries.iter().find(|e| e.name == name).and_then(|e| e.attrs).expect("attributes").fsid;
    assert_eq!(fsid("plain"), ROOT_FSID);
    assert_ne!(fsid("mnt"), ROOT_FSID, "the mounted file system's own fsid");
}

/// On a server without READDIRPLUS every entry needs its LOOKUP, and the
/// caller's limit on them holds.
#[tokio::test]
async fn a_readdir_listing_is_completed_within_the_limit() {
    let c = client(Behaviour { readdirplus: false, page: 10, ..Behaviour::default() });
    populate(&c, 5).await;
    let listing = c.list_dir_filled(&root(), 100, 2).await.expect("list");
    assert!(listing.by_readdir);
    assert_eq!(listing.fill, FillStats { bare: 5, filled: 2, refused: 0, over_limit: 3 });
    assert_eq!(c.transport().calls(), [17, 16, 1, 3, 3]);
    assert_eq!(listing.entries.iter().filter(|e| e.name.starts_with('f') && e.handle.is_some()).count(), 2);
}

/// A LOOKUP reply may leave the attributes out; a GETATTR then fetches them.
/// A refused LOOKUP leaves its entry bare and the rest are still completed. A
/// call that gets no reply ends the fill: half a listing is not passed off as
/// a whole one.
#[tokio::test]
async fn filling_copes_with_what_lookup_answers() {
    let c = client(Behaviour { plus_details: false, lookup_attrs: false, page: 10, ..Behaviour::default() });
    populate(&c, 2).await;
    let listing = c.list_dir_filled(&root(), 100, usize::MAX).await.expect("list");
    assert_eq!(listing.fill.filled, 2);
    assert_eq!(c.transport().calls(), [17, 1, 3, 1, 3, 1]);
    assert!(listing.entries.iter().filter(|e| e.name.starts_with('f')).all(|e| e.attrs.is_some() && e.handle.is_some()));

    let c = client(Behaviour { plus_details: false, deny_lookup: Some("f00"), page: 10, ..Behaviour::default() });
    populate(&c, 2).await;
    let listing = c.list_dir_filled(&root(), 100, usize::MAX).await.expect("list");
    assert_eq!(listing.fill, FillStats { bare: 2, filled: 1, refused: 1, over_limit: 0 });
    let refused = listing.entries.iter().find(|e| e.name == "f00").expect("the entry");
    assert!(refused.attrs.is_none() && refused.handle.is_none());

    let c = client(Behaviour { plus_details: false, page: 10, ..Behaviour::default() });
    populate(&c, 3).await;
    // The listing, the GETATTR for `.`, one LOOKUP, and then the call that
    // gets no reply.
    c.transport().fail_rpc_in(4);
    let failed = c.list_dir_filled(&root(), 100, usize::MAX).await.expect_err("no reply");
    assert!(matches!(failed, Nfs3Fault::Rpc(_)), "{failed:?}");
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

/// `filename3` is bytes. A name that is not UTF-8 is listed with its bytes
/// intact and can be looked up, renamed and removed by them; the display
/// name, with its replacement character, names nothing.
#[tokio::test]
async fn a_name_that_is_not_utf8_stays_usable() {
    let c = client(Behaviour::default());
    let latin1: &[u8] = b"caf\xe9.txt";
    let created = c.create_file(&root(), latin1, mode(0o600)).await.expect("create").expect("a handle");

    let listing = c.list_dir(&root(), 100).await.expect("list");
    let entry = listing.iter().find(|e| e.raw_name == latin1).expect("the entry, by its bytes");
    assert_eq!(entry.name, "caf\u{fffd}.txt");
    assert_eq!(entry.handle.as_ref(), Some(&created));

    assert_eq!(c.resolve(&root(), &entry.raw_name).await.expect("lookup by bytes").0, created);
    assert_eq!(status(c.resolve(&root(), &entry.name).await), Nfs3Error::NoEnt);
    assert_eq!(c.walk(&root(), b"/caf\xe9.txt".as_slice()).await.expect("walk by bytes").0, created);

    c.rename_entry(&root(), latin1, &root(), b"\xff\xfe".as_slice()).await.expect("rename");
    c.unlink(&root(), b"\xff\xfe".as_slice()).await.expect("remove");
    assert_eq!(status(c.resolve(&root(), latin1).await), Nfs3Error::NoEnt);

    // A symbolic link's target is bytes too.
    c.create_symlink(&root(), "link", b"/srv/\xe9".as_slice(), mode(0o777)).await.expect("symlink");
    let (link, _) = c.resolve(&root(), "link").await.expect("lookup");
    assert_eq!(c.read_link_raw(&link).await.expect("readlink"), b"/srv/\xe9");
    assert_eq!(c.read_link(&link).await.expect("readlink"), "/srv/\u{fffd}");
}

/// `walk` sends each component as it is and skips empty ones.
#[tokio::test]
async fn a_path_is_walked_component_by_component() {
    let c = client(Behaviour::default());
    // MKDIR's reply carries no handle here, as a server's may not.
    assert!(c.create_dir(&root(), "a", mode(0o755)).await.expect("mkdir").is_none());
    let (a, attrs) = c.resolve(&root(), "a").await.expect("lookup");
    assert_eq!(attrs.expect("attributes").file_type, FileType::Directory);
    assert!(c.is_dir(&a).await.expect("getattr"));
    c.create_dir(&a, "b", mode(0o755)).await.expect("mkdir");
    let (b, _) = c.resolve(&a, "b").await.expect("lookup");
    let file = c.create_file(&b, "leaf", mode(0o644)).await.expect("create").expect("a handle");

    assert_eq!(c.walk(&root(), "/a//b/leaf").await.expect("walk").0, file);
    assert_eq!(c.walk(&root(), "a/b/../b/./leaf").await.expect("walk").0, file);
    assert_eq!(c.walk(&root(), "").await.expect("walk").0, root());
    assert_eq!(status(c.walk(&root(), "a/missing/leaf").await), Nfs3Error::NoEnt);
    assert_eq!(status(c.walk(&root(), "a/b/leaf/under").await), Nfs3Error::NotDir);

    assert_eq!(status(c.remove_dir(&root(), "a").await), Nfs3Error::NotEmpty);
    assert_eq!(status(c.unlink(&a, "b").await), Nfs3Error::IsDir);
    c.unlink(&b, "leaf").await.expect("remove");
    c.remove_dir(&a, "b").await.expect("rmdir");
    c.remove_dir(&root(), "a").await.expect("rmdir");
}

// ---------------------------------------------------------------------------
// Reading and writing
// ---------------------------------------------------------------------------

/// A short read is not the end of the file (RFC 1813 sec. 3.3.6): only the
/// eof flag is.
#[tokio::test]
async fn a_file_is_read_through_short_reads() {
    let c = client(Behaviour { max_read: 7, ..Behaviour::default() });
    let fh = c.create_file(&root(), "data", mode(0o644)).await.expect("create").expect("a handle");
    let content: Vec<u8> = (0..100u8).collect();
    assert_eq!(c.write_at(&fh, 0, &content, WriteStable::FileSync).await.expect("write").count, 100);

    let chunk = c.read_at(&fh, 10, 50).await.expect("read");
    assert_eq!(chunk.data, &content[10..17]);
    assert!(!chunk.eof);
    assert_eq!(chunk.attrs.expect("attributes").size, 100);

    assert_eq!(c.read_all(&fh, 1000).await.expect("read"), content);
    let whole = c.read_all_capped(&fh, 100).await.expect("read");
    assert!(!whole.truncated, "the cap is the file's length exactly");
    assert_eq!(whole.value, content);
    let cut = c.read_all_capped(&fh, 30).await.expect("read");
    assert!(cut.truncated);
    assert_eq!(cut.value, &content[..30]);
    let none = c.read_all_capped(&fh, 0).await.expect("read");
    assert!(none.truncated && none.value.is_empty());
}

/// A server may take fewer bytes than it was sent (RFC 1813 sec. 3.3.7). The
/// count says so; it is not an error.
#[tokio::test]
async fn a_short_write_reports_what_was_taken() {
    let c = client(Behaviour { max_write: 16, ..Behaviour::default() });
    let fh = c.create_file(&root(), "data", mode(0o644)).await.expect("create").expect("a handle");
    let ack = c.write_at(&fh, 0, &[7u8; 40], stable_how::FILE_SYNC).await.expect("write");
    assert_eq!(ack.count, 16);
    assert_eq!(ack.committed, stable_how::FILE_SYNC);
    assert_eq!(c.attrs(&fh).await.expect("getattr").size, 16);
}

/// Unstable writes are safe once COMMIT returns the verifier they returned
/// (RFC 1813 sec. 3.3.21). After a restart it returns another.
#[tokio::test]
async fn the_write_verifier_tells_a_restart() {
    let c = client(Behaviour::default());
    let fh = c.create_file(&root(), "data", mode(0o644)).await.expect("create").expect("a handle");
    let ack = c.write_at(&fh, 0, b"unstable", WriteStable::Unstable).await.expect("write");
    assert_eq!(ack.committed, stable_how::UNSTABLE);
    assert_eq!(c.commit_range(&fh, 0, 8).await.expect("commit"), ack.verifier);
    assert_eq!(c.commit_verifier(&fh).await.expect("commit"), ack.verifier);

    c.transport().restart();
    assert_ne!(c.commit_verifier(&fh).await.expect("commit"), ack.verifier);
    // DATA_SYNC may be answered with FILE_SYNC, never with less.
    assert_eq!(c.write_at(&fh, 0, b"synced", WriteStable::DataSync).await.expect("write").committed, stable_how::FILE_SYNC);
}

// ---------------------------------------------------------------------------
// Creating
// ---------------------------------------------------------------------------

/// UNCHECKED accepts an existing file, GUARDED refuses one, and EXCLUSIVE
/// accepts one only from the verifier that made it (RFC 1813 sec. 3.3.8).
#[tokio::test]
async fn the_three_create_modes_differ_on_an_existing_file() {
    let c = client(Behaviour::default());
    let fh = c.create_file(&root(), "f", mode(0o644)).await.expect("create").expect("a handle");
    c.write_at(&fh, 0, b"contents", WriteStable::FileSync).await.expect("write");

    // UNCHECKED on an existing file: the same file, and a size of 0 empties it.
    let again = c.create_file(&root(), "f", sattr3 { size: Nfs3Option::Some(0), ..mode(0o600) }).await.expect("create").expect("a handle");
    assert_eq!(again, fh);
    let attrs = c.attrs(&fh).await.expect("getattr");
    assert_eq!((attrs.size, attrs.mode), (0, 0o644), "the size is applied to an existing file and the mode is not");

    assert_eq!(status(c.create_file_guarded(&root(), "f", mode(0o644)).await), Nfs3Error::Exist);
    c.create_file_guarded(&root(), "g", mode(0o640)).await.expect("create").expect("a handle");

    let x = c.create_file_exclusive(&root(), "x", [1; 8]).await.expect("create").expect("a handle");
    // The request again, as after a lost reply: the same file, no error.
    assert_eq!(c.create_file_exclusive(&root(), "x", [1; 8]).await.expect("create again"), Some(x.clone()));
    // Someone else's exclusive create of the same name.
    assert_eq!(status(c.create_file_exclusive(&root(), "x", [2; 8]).await), Nfs3Error::Exist);
    // The attributes are the caller's to set afterwards.
    assert_eq!(c.set_attrs(&x, mode(0o640)).await.expect("setattr").expect("attributes").mode, 0o640);
}

#[tokio::test]
async fn special_files_are_made_by_type() {
    let c = client(Behaviour::default());
    for (name, kind, file_type, rdev) in
        [("chr", SpecialFile::Character { major: 1, minor: 3 }, FileType::Character, (1, 3)), ("blk", SpecialFile::Block { major: 8, minor: 16 }, FileType::Block, (8, 16)), ("sock", SpecialFile::Socket, FileType::Socket, (0, 0)), ("fifo", SpecialFile::Fifo, FileType::Fifo, (0, 0))]
    {
        let fh = c.make_node(&root(), name, kind, mode(0o660)).await.expect("mknod").expect("a handle");
        let attrs = c.attrs(&fh).await.expect("getattr");
        assert_eq!((attrs.file_type, attrs.rdev, attrs.mode), (file_type, rdev, 0o660), "{name}");
    }
    assert_eq!(status(c.make_node(&root(), "fifo", SpecialFile::Fifo, mode(0o600)).await), Nfs3Error::Exist);

    // The raw client can ask for a type MKNOD does not make; the server
    // says NFS3ERR_BADTYPE (RFC 1813 sec. 3.3.11).
    let args = MKNOD3args { where_: diropargs3 { dir: nfs_fh3 { data: Opaque::owned(ROOT.to_vec()) }, name: filename3(Opaque::borrowed(b"reg")) }, what: mknoddata3::Other(ftype3::NF3REG) };
    let res = c.mknod(&args).await.expect("a reply");
    assert!(matches!(res, nfs_v3::wire::Nfs3Result::Err((nfs_v3::wire::nfsstat3::NFS3ERR_BADTYPE, _))), "{res:?}");
}

#[tokio::test]
async fn links_point_at_the_same_object() {
    let c = client(Behaviour::default());
    let fh = c.create_file(&root(), "one", mode(0o644)).await.expect("create").expect("a handle");
    c.hard_link(&fh, &root(), "two").await.expect("link");
    assert_eq!(c.resolve(&root(), "two").await.expect("lookup").0, fh);
    assert_eq!(c.attrs(&fh).await.expect("getattr").nlink, 2);
    assert_eq!(status(c.hard_link(&fh, &root(), "two").await), Nfs3Error::Exist);
    assert_eq!(status(c.read_link(&fh).await), Nfs3Error::Inval);
}

// ---------------------------------------------------------------------------
// Attributes and file system information
// ---------------------------------------------------------------------------

/// A guarded SETATTR is applied only while the object's ctime is the one
/// given (RFC 1813 sec. 3.3.2).
#[tokio::test]
async fn a_guarded_setattr_refuses_a_changed_object() {
    let c = client(Behaviour::default());
    let fh = c.create_file(&root(), "f", mode(0o644)).await.expect("create").expect("a handle");
    let seen = c.attrs(&fh).await.expect("getattr").ctime;

    let after = c.set_attrs_guarded(&fh, mode(0o600), seen).await.expect("setattr").expect("attributes");
    assert_eq!(after.mode, 0o600);
    assert_ne!(after.ctime, seen, "the change moved the ctime");
    // The ctime read before that change no longer matches.
    assert_eq!(status(c.set_attrs_guarded(&fh, mode(0o666), seen).await), Nfs3Error::NotSync);
    assert_eq!(c.attrs(&fh).await.expect("getattr").mode, 0o600);
    // An unguarded one goes through, and truncates.
    c.write_at(&fh, 0, b"0123456789", WriteStable::FileSync).await.expect("write");
    let after = c.set_attrs(&fh, sattr3 { size: Nfs3Option::Some(4), ..sattr3::default() }).await.expect("setattr").expect("attributes");
    assert_eq!(after.size, 4);
    assert_eq!(status(c.set_attrs_guarded(&fh, mode(0o644), NfsTime { seconds: 0, nseconds: 0 }).await), Nfs3Error::NotSync);
}

#[tokio::test]
async fn file_system_information_arrives_whole() {
    let c = client(Behaviour::default());
    c.ping().await.expect("NULL");
    assert_eq!(c.path_conf(&root()).await.expect("pathconf"), PathConf { linkmax: 32_000, name_max: 255, no_trunc: true, chown_restricted: false, case_insensitive: false, case_preserving: true });
    let info = c.info_fs(&root()).await.expect("fsinfo");
    assert_eq!((info.rtmax, info.rtpref, info.rtmult), (1 << 20, 1 << 16, 4096));
    assert_eq!((info.wtmax, info.wtpref, info.wtmult, info.dtpref), (1 << 19, 1 << 15, 512, 8192));
    assert_eq!((info.max_file_size, info.time_delta, info.properties), (u64::MAX >> 1, NfsTime { seconds: 0, nseconds: 1 }, 0x1b));
    let stat = c.stat_fs(&root()).await.expect("fsstat");
    assert_eq!((stat.total_bytes, stat.free_bytes, stat.avail_bytes), (1 << 30, 1 << 29, 1 << 28));
    assert_eq!((stat.total_files, stat.free_files, stat.avail_files, stat.invarsec), (1000, 900, 800, 5));
    // The mask that comes back is the server's, not the one sent.
    assert_eq!(c.check_access(&root(), access::ALL).await.expect("access"), access::ALL & !access::DELETE);
}

// ---------------------------------------------------------------------------
// Failures
// ---------------------------------------------------------------------------

/// A handle of the wrong shape and a handle to nothing are told apart: the
/// two statuses the handle oracle rests on (RFC 1813 sec. 2.6).
#[tokio::test]
async fn a_bad_handle_and_a_stale_one_are_told_apart() {
    let c = client(Behaviour::default());
    let malformed = c.attrs(&FileHandle::from_bytes(&[1, 2, 3])).await.expect_err("refused");
    assert_eq!(malformed.status(), Some(Nfs3Error::BadHandle));
    assert!(!malformed.is_stale());
    let gone = c.attrs(&FileHandle::from_bytes(&999u64.to_be_bytes())).await.expect_err("refused");
    assert_eq!(gone.status(), Some(Nfs3Error::Stale));
    assert!(gone.is_stale());
    assert!(c.resolve(&root(), "nothing").await.expect_err("refused").is_not_found());
    // An empty name is refused, with NFS3ERR_ACCES (RFC 1813 sec. 3.2).
    assert!(c.create_dir(&root(), "", mode(0o755)).await.expect_err("refused").is_permission_denied());
}

/// `NFS3ERR_JUKEBOX` asks for the request again (RFC 1813 sec. 2.6). The
/// client tells the transport so for the procedures whose request can be sent
/// twice without changing its outcome, and a transport with a resend policy,
/// as the test server's is, then serves them. The others are sent once and
/// their JUKEBOX is the caller's to see: had the first attempt taken effect
/// after all, the second would report `EXIST`, `NOENT` or `NOT_SYNC` for the
/// caller's own request.
#[tokio::test]
async fn jukebox_is_resent_only_where_that_is_safe() {
    let c = client(Behaviour::default());
    let file = c.create_file(&root(), "f", mode(0o644)).await.expect("create").expect("a handle");
    c.create_symlink(&root(), "l", "f", mode(0o777)).await.expect("symlink");
    let (link, _) = c.resolve(&root(), "l").await.expect("lookup");
    let ctime = c.attrs(&file).await.expect("getattr").ctime;

    // Answered JUKEBOX twice, then served: three calls of the same procedure.
    macro_rules! resent {
        ($procedure:expr, $call:expr) => {{
            c.transport().clear_calls();
            c.transport().jukebox(2);
            let outcome = $call.await;
            assert!(outcome.is_ok(), "procedure {}: {:?}", $procedure, outcome.err());
            assert_eq!(c.transport().calls(), [$procedure; 3], "procedure {}", $procedure);
        }};
    }
    resent!(1, c.attrs(&file));
    resent!(2, c.set_attrs(&file, mode(0o640)));
    resent!(3, c.resolve(&root(), "f"));
    resent!(4, c.check_access(&file, access::READ));
    resent!(5, c.read_link(&link));
    resent!(6, c.read_at(&file, 0, 16));
    resent!(7, c.write_at(&file, 0, b"data", WriteStable::FileSync));
    resent!(8, c.create_file(&root(), "f", mode(0o644)));
    resent!(8, c.create_file_exclusive(&root(), "x", [7; 8]));
    resent!(16, c.list_names_page(&root(), 0, cookieverf3::default()));
    resent!(17, c.list_dir_page(&root(), 0, cookieverf3::default()));
    resent!(18, c.stat_fs(&root()));
    resent!(19, c.info_fs(&root()));
    resent!(20, c.path_conf(&root()));
    resent!(21, c.commit_range(&file, 0, 0));

    // Sent once, and the status passed on.
    macro_rules! once {
        ($procedure:expr, $call:expr) => {{
            c.transport().clear_calls();
            c.transport().jukebox(2);
            assert_eq!(status($call.await), Nfs3Error::Jukebox, "procedure {}", $procedure);
            assert_eq!(c.transport().calls(), [$procedure], "procedure {}", $procedure);
            c.transport().jukebox(0);
        }};
    }
    once!(2, c.set_attrs_guarded(&file, mode(0o600), ctime));
    once!(8, c.create_file_guarded(&root(), "g", mode(0o644)));
    once!(9, c.create_dir(&root(), "d", mode(0o755)));
    once!(10, c.create_symlink(&root(), "l2", "f", mode(0o777)));
    once!(11, c.make_node(&root(), "p", SpecialFile::Fifo, mode(0o600)));
    once!(12, c.unlink(&root(), "f"));
    once!(13, c.remove_dir(&root(), "d"));
    once!(14, c.rename_entry(&root(), "f", &root(), "h"));
    once!(15, c.hard_link(&file, &root(), "h"));
    // Nothing the server refused took effect.
    assert!(c.resolve(&root(), "f").await.is_ok());
    assert!(c.resolve(&root(), "h").await.expect_err("never created").is_not_found());
    assert!(Nfs3Error::Jukebox.is_transient());
}

/// A call that gets no reply is a transport failure and carries no status.
#[tokio::test]
async fn a_transport_failure_is_not_a_status() {
    let c = client(Behaviour::default());
    c.transport().fail_next_rpc();
    let failed = c.attrs(&root()).await.expect_err("no reply");
    assert!(matches!(failed, Nfs3Fault::Rpc(_)), "{failed:?}");
    assert_eq!(failed.status(), None);
    assert!(!failed.is_stale() && !failed.is_permission_denied() && !failed.is_not_found());
    // The connection is not the client's to give up on: the next call works.
    assert_eq!(expect_ok(c.getattr(&nfs_v3::wire::GETATTR3args { object: root().to_nfs_fh3() }).await.expect("a reply")).obj_attributes.fileid, 1);
}
