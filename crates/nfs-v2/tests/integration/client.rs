//! The client end to end, against the in-process server.
//!
//! These are the behaviours RFC 1094 leaves to the client: paging a
//! directory by cookie without trusting the server to end the listing,
//! reading a file in pieces and not taking a short one for the end,
//! splitting a write at `MAXDATA`, keeping names and link targets as the
//! bytes they are, and telling the shapes of an `NFSPROC_ROOT` reply apart.
//! Every request made here is read by the server through the RFC's XDR, and
//! every reply it sends is built by the RFC's field names, so the values the
//! tests compare crossed the wire in the fields they are named for.

use nfs_v2::wire::{AttrStatRes, DirOpArgs, FType, MAXDATA, NFS2_FIFO_DEV, ReadArgs, ReaddirArgs, ReaddirEntry, SATTR_UNCHANGED, Timeval, WriteArgs, createargs, linkargs, renameargs, sattrargs, symlinkargs};
use nfs_v2::{Nfs2Client, Nfs2Error, Nfs2FileAttr, Nfs2FileHandle, Nfs2RawClient, Nfs2SetAttr, Nfs2Stat, READ_FILE_MAX_BYTES};

use crate::server::{self, BLOCK_SIZE, Behaviour, CLOCK_EPOCH, CLOCK_USECONDS, Call, FSID, Fault, NO_DEVICE, OWNER, OddPage, Planted, STATFS, Server};
use crate::spec::spec;

type Client = Nfs2Client<Server>;

fn client(behaviour: Behaviour) -> Client {
    Nfs2Client::new(Server::new(behaviour))
}

fn root() -> Nfs2FileHandle {
    Nfs2FileHandle(server::root())
}

fn mode(mode: u32) -> Nfs2SetAttr {
    Nfs2SetAttr { mode, ..Nfs2SetAttr::UNCHANGED }
}

/// `count` files named `f00`, `f01`, ... in the root. The calls that made
/// them are forgotten.
async fn populate(c: &Client, count: usize) {
    for i in 0..count {
        c.create(&root(), &format!("f{i:02}"), &mode(0o644)).await.expect("create");
    }
    c.transport().clear_calls();
}

/// A file in the root holding `content`. The calls that made it are
/// forgotten.
async fn file_with(c: &Client, content: &[u8]) -> Nfs2FileHandle {
    let (fh, _) = c.create(&root(), "data", &mode(0o644)).await.expect("create");
    c.write_all(&fh, 0, content).await.expect("write");
    c.transport().clear_calls();
    fh
}

/// `len` bytes that repeat with a period no chunk size divides.
fn content(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 253) as u8).collect()
}

fn status<T: std::fmt::Debug>(res: Result<T, Nfs2Error<Fault>>) -> Nfs2Stat {
    res.expect_err("a refusal").status().expect("a status, not a transport failure")
}

/// The names of a listing whose names are text.
fn listed(entries: &[ReaddirEntry]) -> Vec<String> {
    entries.iter().map(|e| String::from_utf8(e.name.clone()).expect("a name that is text")).collect()
}

/// The calls of one procedure among those the server recorded.
fn calls_of(c: &Client, name: &str) -> Vec<Call> {
    c.transport().calls().into_iter().filter(|call| call.name == name).collect()
}

/// The names of the RFC's procedure table, in its order.
fn procedure_table() -> Vec<&'static str> {
    spec().procedures().iter().map(|p| p.name.trim_start_matches("NFSPROC_")).collect()
}

// ---------------------------------------------------------------------------
// Every procedure
// ---------------------------------------------------------------------------

/// Each method once, where it succeeds. The server names a call by looking
/// its procedure number up in the RFC's table, so the list at the end is the
/// numbers the client sent.
#[tokio::test]
async fn every_method_calls_its_procedure() {
    let c = client(Behaviour { page: 10, ..Behaviour::default() });
    c.null().await.expect("NULL");
    assert_eq!(c.getattr(&root()).await.expect("GETATTR").ftype, FType::Directory);

    let (dir, made) = c.mkdir(&root(), "dir", &mode(0o750)).await.expect("MKDIR");
    assert_eq!((made.ftype, made.mode, made.uid, made.gid), (FType::Directory, 0o040_750, OWNER.0, OWNER.1));
    let (file, made) = c.create(&dir, "file", &mode(0o640)).await.expect("CREATE");
    assert_eq!((made.ftype, made.mode, made.size, made.nlink), (FType::Regular, 0o100_640, 0, 1));
    assert_eq!(c.setattr(&file, &mode(0o600)).await.expect("SETATTR").mode, 0o100_600);
    let (found, attrs) = c.lookup(&dir, "file").await.expect("LOOKUP");
    assert_eq!((found, attrs.fileid, attrs.mode), (file, made.fileid, 0o100_600));

    assert_eq!(c.write(&file, 0, b"hello, world".to_vec()).await.expect("WRITE").size, 12);
    let (attrs, data) = c.read(&file, 7, 100).await.expect("READ");
    assert_eq!((attrs.size, data.as_slice()), (12, b"world".as_slice()));

    c.symlink(&dir, "link", "file", &Nfs2SetAttr::UNCHANGED).await.expect("SYMLINK");
    let (link, attrs) = c.lookup(&dir, "link").await.expect("LOOKUP");
    assert_eq!((attrs.ftype, attrs.mode, attrs.size), (FType::Symlink, 0o120_777, 4));
    assert_eq!(c.readlink(&link).await.expect("READLINK"), "file");
    assert_eq!(c.readlink_raw(&link).await.expect("READLINK"), b"file");

    c.link(&file, &dir, "twin").await.expect("LINK");
    c.rename(&dir, "twin", &root(), "moved").await.expect("RENAME");
    let (moved, attrs) = c.lookup(&root(), "moved").await.expect("LOOKUP");
    assert_eq!((moved, attrs.nlink), (file, 2), "the link is the file, under another name and in another directory");

    let page = c.readdir(&dir, 0, 4096).await.expect("READDIR");
    assert_eq!(listed(&page.entries), [".", "..", "file", "link"]);
    assert!(page.eof);
    let fs = c.statfs(&root()).await.expect("STATFS");
    assert_eq!((fs.status, [fs.tsize, fs.bsize, fs.blocks, fs.bfree, fs.bavail]), (Nfs2Stat::Ok, STATFS));

    assert_eq!(c.lookup_path(&root(), "dir/file").await.expect("walk").0, file);
    assert_eq!(c.read_file(&file).await.expect("read"), b"hello, world");

    c.remove(&root(), "moved").await.expect("REMOVE");
    assert_eq!(c.getattr(&file).await.expect("GETATTR").nlink, 1);
    c.remove(&dir, "link").await.expect("REMOVE");
    c.remove(&dir, "file").await.expect("REMOVE");
    c.rmdir(&root(), "dir").await.expect("RMDIR");
    c.writecache().await.expect("WRITECACHE");
    assert_eq!(c.root().await.expect("ROOT"), None);

    let called = c.transport().procedures();
    assert_eq!(
        called,
        ["NULL", "GETATTR", "MKDIR", "CREATE", "SETATTR", "LOOKUP", "WRITE", "READ", "SYMLINK", "LOOKUP", "READLINK", "READLINK", "LINK", "RENAME", "LOOKUP", "READDIR", "STATFS", "GETATTR", "LOOKUP", "LOOKUP", "READ", "REMOVE", "GETATTR", "REMOVE", "REMOVE", "RMDIR", "WRITECACHE", "ROOT"]
    );
    for procedure in procedure_table() {
        assert!(called.contains(&procedure), "{procedure} was never called");
    }
    // The object is gone with its last name.
    assert_eq!(status(c.getattr(&file).await), Nfs2Stat::Stale);
    let looked_up: Vec<Vec<u8>> = c.into_transport().calls().iter().filter(|call| call.name == "LOOKUP").map(|call| call.bytes("name").to_vec()).collect();
    assert_eq!(looked_up, [b"file".to_vec(), b"link".to_vec(), b"moved".to_vec(), b"dir".to_vec(), b"file".to_vec()]);
}

/// The fourteen fields of `fattr` (RFC 1094 sec. 2.3.5), each with a value
/// no other has, so that one decoded from another's place shows.
#[tokio::test]
async fn attributes_arrive_in_their_own_fields() {
    let c = client(Behaviour::default());
    c.create(&root(), "first", &mode(0o644)).await.expect("create");
    let (file, _) = c.create(&root(), "f", &mode(0o644)).await.expect("create");
    c.write(&file, 0, vec![7; 5000]).await.expect("write");
    c.link(&file, &root(), "g").await.expect("link");
    let (atime, mtime) = (Timeval { seconds: 11, useconds: 12 }, Timeval { seconds: 13, useconds: 14 });
    let a = c.setattr(&file, &Nfs2SetAttr { mode: 0o4751, uid: 1001, gid: 2002, size: SATTR_UNCHANGED, atime, mtime }).await.expect("setattr");

    // The type is in the mode bits as well (0100000 for a regular file).
    assert_eq!((a.ftype, a.mode, a.nlink, a.uid, a.gid), (FType::Regular, 0o104_751, 2, 1001, 2002));
    assert_eq!((a.size, a.blocksize, a.rdev, a.blocks, a.fsid), (5000, BLOCK_SIZE, NO_DEVICE, 10, FSID));
    assert_eq!((a.atime, a.mtime), (atime, mtime));
    // The server's own clock, which SETATTR moved on.
    assert!(a.ctime.seconds > CLOCK_EPOCH, "{:?}", a.ctime);
    assert_eq!(a.ctime.useconds, CLOCK_USECONDS);

    // GETATTR, LOOKUP and READ carry the same attributes, and READDIR the
    // same `fileid` (RFC 1094 sec. 2.2.17).
    let again = c.getattr(&file).await.expect("getattr");
    let (_, looked_up) = c.lookup(&root(), "g").await.expect("lookup");
    let (read, _) = c.read(&file, 0, 1).await.expect("read");
    for other in [again, looked_up, read] {
        assert_eq!(format!("{other:?}"), format!("{a:?}"));
    }
    let listing = c.list_dir(&root(), 100).await.expect("list");
    let entry = |name: &[u8]| listing.entries.iter().find(|e| e.name == name).expect("the entry").fileid;
    assert_eq!((entry(b"f"), entry(b"g")), (a.fileid, a.fileid));
    assert_ne!(entry(b"first"), a.fileid);
    assert_eq!(entry(b"."), c.getattr(&root()).await.expect("getattr").fileid);
}

// ---------------------------------------------------------------------------
// Directories
// ---------------------------------------------------------------------------

/// READDIR is continued with the cookie of the last entry read (RFC 1094
/// sec. 2.2.17). The server refuses a cookie it never gave out, so each page
/// arriving is the proof that its cookie went back as it came.
#[tokio::test]
async fn a_page_continues_from_the_cookie_before_it() {
    let c = client(Behaviour { page: 3, ..Behaviour::default() });
    populate(&c, 5).await;
    let first = c.readdir(&root(), 0, 4096).await.expect("page");
    assert_eq!(listed(&first.entries), [".", "..", "f00"]);
    assert!(!first.eof);
    let second = c.readdir(&root(), first.entries[2].cookie, 4096).await.expect("page");
    assert_eq!(listed(&second.entries), ["f01", "f02", "f03"]);
    assert!(!second.eof);
    let third = c.readdir(&root(), second.entries[2].cookie, 4096).await.expect("page");
    assert_eq!(listed(&third.entries), ["f04"]);
    assert!(third.eof, "the flag is the server's, and this is the page it sets it on");
    // Any entry's cookie continues after that entry, not only a page's last.
    let middle = c.readdir(&root(), first.entries[0].cookie, 4096).await.expect("page");
    assert_eq!(listed(&middle.entries), ["..", "f00", "f01"]);

    let calls = c.transport().calls();
    assert_eq!(calls.iter().map(|call| call.name).collect::<Vec<_>>(), ["READDIR"; 4]);
    // "The special cookie zero (all bits zero)" starts the directory.
    assert_eq!(calls[0].bytes("cookie"), [0; 4]);
    assert_ne!(calls[1].bytes("cookie"), [0; 4]);
    assert_ne!(calls[1].bytes("cookie"), calls[2].bytes("cookie"));
    for call in &calls {
        assert_eq!((call.bytes("dir"), call.u32("count")), (server::root().as_slice(), 4096));
    }
}

/// `count` is the most bytes of entries a reply may hold (RFC 1094
/// sec. 2.2.17), and the server keeps to the one the caller gave.
#[tokio::test]
async fn the_count_given_bounds_the_page() {
    let c = client(Behaviour { page: 100, ..Behaviour::default() });
    populate(&c, 10).await;
    // Twelve bytes around the entries, and twenty for each entry with a name
    // of up to four bytes: four entries fit in a hundred.
    let small = c.readdir(&root(), 0, 100).await.expect("page");
    assert_eq!(listed(&small.entries), [".", "..", "f00", "f01"]);
    assert!(!small.eof);
    let whole = c.readdir(&root(), 0, 8192).await.expect("page");
    assert_eq!(whole.entries.len(), 12);
    assert!(whole.eof);
    assert_eq!(calls_of(&c, "READDIR").iter().map(|call| call.u32("count")).collect::<Vec<_>>(), [100, 8192]);
}

#[tokio::test]
async fn a_directory_is_listed_across_pages() {
    let c = client(Behaviour { page: 3, ..Behaviour::default() });
    populate(&c, 10).await;
    let listing = c.list_dir(&root(), 100).await.expect("list");
    assert!(!listing.truncated);
    assert_eq!(listed(&listing.entries), [".", "..", "f00", "f01", "f02", "f03", "f04", "f05", "f06", "f07", "f08", "f09"]);
    // Twelve entries, three to a page: four READDIRs, the last of which
    // carries `eof`, and no call after it.
    let calls = c.transport().calls();
    assert_eq!(calls.iter().map(|call| call.name).collect::<Vec<_>>(), ["READDIR"; 4]);
    // Each page was asked for with the cookie of the entry before it (the
    // crate holds the four opaque bytes as the big-endian word they spell),
    // and for as much as one reply can hold (`MAXDATA`, RFC 1094 sec. 3.5).
    assert_eq!(calls[0].bytes("cookie"), [0; 4]);
    for (call, last) in calls[1..].iter().zip([2, 5, 8]) {
        assert_eq!(call.bytes("cookie"), listing.entries[last].cookie.to_be_bytes(), "after {:?}", listed(&listing.entries[last..=last]));
    }
    assert!(calls.iter().all(|call| call.u32("count") == 8192));

    // A directory that fits in one page is one call.
    let c = client(Behaviour { page: 100, ..Behaviour::default() });
    populate(&c, 10).await;
    assert_eq!(c.list_dir(&root(), 100).await.expect("list").entries.len(), 12);
    assert_eq!(c.transport().procedures(), ["READDIR"]);
}

/// The caller's limit bounds the listing, and `truncated` says whether the
/// server had been heard to end it.
#[tokio::test]
async fn a_listing_stops_at_the_callers_limit() {
    let c = client(Behaviour { page: 4, ..Behaviour::default() });
    populate(&c, 10).await;

    // In the middle of a page: the rest of that page is dropped.
    let cut = c.list_dir(&root(), 5).await.expect("list");
    assert_eq!(listed(&cut.entries), [".", "..", "f00", "f01", "f02"]);
    assert!(cut.truncated);
    assert_eq!(c.transport().procedures(), ["READDIR"; 2]);

    // At the end of a page that is not the last: no further page is read,
    // so the listing cannot be called whole.
    c.transport().clear_calls();
    let cut = c.list_dir(&root(), 8).await.expect("list");
    assert_eq!(cut.entries.len(), 8);
    assert!(cut.truncated);
    assert_eq!(c.transport().procedures(), ["READDIR"; 2]);

    // One short of the directory.
    let cut = c.list_dir(&root(), 11).await.expect("list");
    assert_eq!(cut.entries.len(), 11);
    assert!(cut.truncated);

    // Exactly the directory: all of it, and the server said it ended.
    let exact = c.list_dir(&root(), 12).await.expect("list");
    assert_eq!(exact.entries.len(), 12);
    assert!(!exact.truncated);

    // No room at all still asks once, and what came is not kept.
    c.transport().clear_calls();
    let none = c.list_dir(&root(), 0).await.expect("list");
    assert_eq!(listed(&none.entries), Vec::<String>::new());
    assert!(none.truncated);
    assert_eq!(c.transport().procedures(), ["READDIR"]);
}

/// A server that never sets `eof` is not followed for ever: the page with
/// nothing in it ends the listing, which has everything and is still marked
/// as not known to be whole.
#[tokio::test]
async fn a_server_that_never_says_eof_is_left() {
    let c = client(Behaviour { page: 3, never_eof: true, ..Behaviour::default() });
    populate(&c, 5).await;
    let listing = c.list_dir(&root(), 100).await.expect("list");
    assert_eq!(listed(&listing.entries), [".", "..", "f00", "f01", "f02", "f03", "f04"]);
    assert!(listing.truncated);
    // Three pages with entries, and the empty one.
    assert_eq!(c.transport().procedures(), ["READDIR"; 4]);
    assert!(!c.readdir(&root(), listing.entries[6].cookie, 4096).await.expect("page").eof);
}

/// A page whose last cookie is the cookie it was asked with would be asked
/// for again and again. The listing keeps the page and stops.
#[tokio::test]
async fn a_cookie_that_does_not_advance_ends_the_listing() {
    let c = client(Behaviour { page: 3, odd_page: Some((3, OddPage::Stuck)), ..Behaviour::default() });
    populate(&c, 10).await;
    let listing = c.list_dir(&root(), 100).await.expect("list");
    assert_eq!(listed(&listing.entries), [".", "..", "f00", "f01", "f02", "f03"]);
    assert!(listing.truncated);
    assert_eq!(c.transport().procedures(), ["READDIR"; 2]);

    // The same at the start of the directory, where the cookie is zero.
    let c = client(Behaviour { page: 3, odd_page: Some((0, OddPage::Stuck)), ..Behaviour::default() });
    populate(&c, 10).await;
    let listing = c.list_dir(&root(), 100).await.expect("list");
    assert_eq!(listed(&listing.entries), [".", "..", "f00"]);
    assert!(listing.truncated);
    assert_eq!(c.transport().procedures(), ["READDIR"]);
}

#[tokio::test]
async fn an_empty_page_without_eof_ends_the_listing() {
    let c = client(Behaviour { page: 3, odd_page: Some((3, OddPage::Empty)), ..Behaviour::default() });
    populate(&c, 10).await;
    let listing = c.list_dir(&root(), 100).await.expect("list");
    assert_eq!(listed(&listing.entries), [".", "..", "f00"]);
    assert!(listing.truncated);
    assert_eq!(c.transport().procedures(), ["READDIR"; 2]);
    // The page by itself: nothing in it, and not the end.
    let page = c.readdir(&root(), listing.entries[2].cookie, 4096).await.expect("page");
    assert_eq!((page.entries.len(), page.eof), (0, false));
}

/// A page that fails takes the listing with it, whatever was read before.
#[tokio::test]
async fn a_failure_on_a_later_page_fails_the_listing() {
    let c = client(Behaviour { page: 3, odd_page: Some((6, OddPage::Refused("NFSERR_STALE"))), ..Behaviour::default() });
    populate(&c, 10).await;
    assert_eq!(status(c.list_dir(&root(), 100).await), Nfs2Stat::Stale);
    assert_eq!(c.transport().procedures(), ["READDIR"; 3]);
    // The limit is reached before the page that fails is asked for.
    assert_eq!(c.list_dir(&root(), 6).await.expect("list").entries.len(), 6);

    let c = client(Behaviour { page: 3, ..Behaviour::default() });
    populate(&c, 10).await;
    c.transport().fail_rpc_in(2);
    let failed = c.list_dir(&root(), 100).await.expect_err("no reply to the second page");
    assert!(matches!(failed, Nfs2Error::Rpc(Fault::NoReply)), "{failed:?}");
    assert_eq!(c.transport().procedures(), ["READDIR"; 2]);
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/// A READ holds at most `MAXDATA` bytes (RFC 1094 sec. 3.5), so a full one
/// is not the end of the file: the size in the attributes that come with it
/// is.
#[tokio::test]
async fn a_file_longer_than_one_read_is_read_whole() {
    let c = client(Behaviour::default());
    let bytes = content(20_000);
    let fh = file_with(&c, &bytes).await;
    assert_eq!(c.read_file(&fh).await.expect("read"), bytes);
    let reads = c.transport().calls();
    assert_eq!(reads.iter().map(|call| (call.name, call.u32("offset"), call.u32("count"), call.u32("totalcount"))).collect::<Vec<_>>(), [("READ", 0, 8192, 0), ("READ", 8192, 8192, 0), ("READ", 16_384, 8192, 0)]);
    assert!(reads.iter().all(|call| call.bytes("file") == fh.0));
    // Asked for more than a reply can hold, the server sends what one can.
    let (attrs, chunk) = c.read(&fh, 5, 100_000).await.expect("read");
    assert_eq!((attrs.size, chunk.as_slice()), (20_000, &bytes[5..5 + MAXDATA]));

    // A file of exactly one READ is one READ: its size says it is over.
    let c = client(Behaviour::default());
    let bytes = content(MAXDATA);
    let fh = file_with(&c, &bytes).await;
    assert_eq!(c.read_file(&fh).await.expect("read"), bytes);
    assert_eq!(c.transport().procedures(), ["READ"]);
}

/// READ returns "up to" what was asked for (RFC 1094 sec. 2.2.7). Fewer
/// bytes are not the end of the file, and the next READ starts where they
/// stopped.
#[tokio::test]
async fn a_short_read_is_not_the_end_of_the_file() {
    let c = client(Behaviour { max_read: 1000, ..Behaviour::default() });
    let bytes = content(5500);
    let fh = file_with(&c, &bytes).await;

    let (attrs, chunk) = c.read(&fh, 100, 4000).await.expect("read");
    assert_eq!((attrs.size, chunk.as_slice()), (5500, &bytes[100..1100]));
    c.transport().clear_calls();

    assert_eq!(c.read_file(&fh).await.expect("read"), bytes);
    assert_eq!(calls_of(&c, "READ").iter().map(|call| call.u32("offset")).collect::<Vec<_>>(), [0, 1000, 2000, 3000, 4000, 5000]);
}

#[tokio::test]
async fn an_empty_file_reads_as_nothing() {
    let c = client(Behaviour::default());
    let fh = file_with(&c, b"").await;
    assert_eq!(c.read_file(&fh).await.expect("read"), Vec::<u8>::new());
    assert_eq!(c.transport().procedures(), ["READ"]);
    // A READ at or past the end is not an error either.
    let (attrs, chunk) = c.read(&fh, 10, 10).await.expect("read");
    assert_eq!((attrs.size, chunk), (0, Vec::new()));
}

/// The size a server reports is not the only end of a read. A READ that
/// returns nothing is one as well, or a server that reports a size and does
/// not deliver it would be asked for ever.
#[tokio::test]
async fn a_read_that_returns_nothing_ends_the_file() {
    let c = client(Behaviour { max_read: 0, ..Behaviour::default() });
    let fh = file_with(&c, &content(5500)).await;
    let (attrs, chunk) = c.read(&fh, 0, 100).await.expect("read");
    assert_eq!((attrs.size, chunk), (5500, Vec::new()));
    c.transport().clear_calls();

    assert_eq!(c.read_file(&fh).await.expect("read"), Vec::<u8>::new());
    assert_eq!(c.transport().procedures(), ["READ"]);
}

/// A file the server does not store is read back byte for byte, from
/// offsets that fall on no boundary of its pattern.
#[tokio::test]
async fn what_is_read_is_what_is_at_each_offset() {
    let c = client(Behaviour { max_read: 3000, ..Behaviour::default() });
    let fh = Nfs2FileHandle(c.transport().plant(b"pattern", Planted::Pattern(100_000)));
    let bytes = c.read_file(&fh).await.expect("read");
    assert_eq!(bytes.len(), 100_000);
    assert!(bytes.iter().enumerate().all(|(offset, byte)| *byte == server::pattern(offset)));
}

/// `read_file` gives up on a file larger than it will hold as soon as a
/// READ reports such a size, before it has read 256 MiB of it. The server
/// stores none of the file: it says it is 4 GiB - 1 long and answers each
/// READ from the offset.
#[tokio::test]
async fn a_file_over_the_limit_is_refused_on_its_reported_size() {
    let c = client(Behaviour::default());
    let fh = Nfs2FileHandle(c.transport().plant(b"huge", Planted::Pattern(u32::MAX)));
    assert_eq!(c.getattr(&fh).await.expect("getattr").size, u32::MAX);
    c.transport().clear_calls();

    let refused = c.read_file(&fh).await.expect_err("too large");
    assert!(matches!(refused, Nfs2Error::TooLarge { limit: READ_FILE_MAX_BYTES }), "{refused:?}");
    assert_eq!(refused.status(), None);
    assert_eq!(refused.to_string(), format!("NFSv2: data exceeds the client's {READ_FILE_MAX_BYTES}-byte limit"));
    // The first READ's attributes are enough.
    let reads = c.transport().calls();
    assert_eq!(reads.len(), 1);
    assert_eq!(reads.last().expect("a call").u32("offset"), 0);

    // One byte under the reported limit is not refused by size: the client
    // starts reading. (Reading all of it is what the limit is for, so the
    // test stops at the first page.)
    let at_limit = u32::try_from(READ_FILE_MAX_BYTES).expect("fits");
    let fh = Nfs2FileHandle(c.transport().plant(b"at-limit", Planted::Pattern(at_limit)));
    let (attrs, chunk) = c.read(&fh, 0, 8192).await.expect("read");
    assert_eq!((attrs.size, chunk.len()), (at_limit, MAXDATA));
}

// ---------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------

/// `write_all` puts at most `MAXDATA` bytes in a WRITE (RFC 1094 sec. 3.5),
/// each at the offset the one before it ended. The server's reading of the
/// RFC's XDR allows no more in one, so an unsplit write would fail there.
#[tokio::test]
async fn a_long_write_is_split_at_maxdata() {
    let c = client(Behaviour::default());
    let (fh, _) = c.create(&root(), "data", &mode(0o644)).await.expect("create");
    let bytes = content(20_000);
    c.transport().clear_calls();

    let attrs = c.write_all(&fh, 100, &bytes).await.expect("write");
    assert_eq!(attrs.size, 20_100, "the attributes are those after the last WRITE");
    let writes = c.transport().calls();
    assert_eq!(writes.iter().map(|call| (call.name, call.u32("offset"), call.bytes("data").len())).collect::<Vec<_>>(), [("WRITE", 100, 8192), ("WRITE", 8292, 8192), ("WRITE", 16_484, 3616)]);
    assert_eq!(writes.iter().flat_map(|call| call.bytes("data").to_vec()).collect::<Vec<_>>(), bytes);
    // `beginoffset` and `totalcount` are ignored by the server (RFC 1094
    // sec. 2.2.9) and go out as zero.
    assert!(writes.iter().all(|call| call.bytes("file") == fh.0 && call.u32("beginoffset") == 0 && call.u32("totalcount") == 0));
    // The gap before the first byte written reads as zeros.
    assert_eq!(c.read_file(&fh).await.expect("read"), [vec![0; 100], bytes].concat());
}

#[tokio::test]
async fn a_write_is_split_only_past_maxdata() {
    for (len, chunks) in [(1, vec![1]), (MAXDATA - 1, vec![MAXDATA - 1]), (MAXDATA, vec![MAXDATA]), (MAXDATA + 1, vec![MAXDATA, 1]), (2 * MAXDATA, vec![MAXDATA, MAXDATA]), (2 * MAXDATA + 1, vec![MAXDATA, MAXDATA, 1])] {
        let c = client(Behaviour::default());
        let (fh, _) = c.create(&root(), "data", &mode(0o644)).await.expect("create");
        let bytes = content(len);
        c.transport().clear_calls();
        assert_eq!(c.write_all(&fh, 0, &bytes).await.expect("write").size as usize, len);
        assert_eq!(c.transport().calls().iter().map(|call| call.bytes("data").len()).collect::<Vec<_>>(), chunks, "{len} bytes");
        assert_eq!(c.read_file(&fh).await.expect("read"), bytes, "{len} bytes");
    }
}

/// No data is still one WRITE, which the server can refuse, and which
/// changes nothing when it does not.
#[tokio::test]
async fn an_empty_write_is_sent_and_changes_nothing() {
    let c = client(Behaviour::default());
    let fh = file_with(&c, b"contents").await;
    let before = c.getattr(&fh).await.expect("getattr");
    c.transport().clear_calls();

    let after = c.write_all(&fh, 3, b"").await.expect("write");
    let writes = c.transport().calls();
    assert_eq!(writes.iter().map(|call| (call.name, call.u32("offset"), call.bytes("data").len())).collect::<Vec<_>>(), [("WRITE", 3, 0)]);
    assert_eq!(format!("{after:?}"), format!("{before:?}"));
    assert_eq!(c.read_file(&fh).await.expect("read"), b"contents");

    let (dir, _) = c.mkdir(&root(), "dir", &mode(0o755)).await.expect("mkdir");
    assert_eq!(status(c.write_all(&dir, 0, b"").await), Nfs2Stat::IsDir);
}

/// An offset is 32 bits (RFC 1094 sec. 2.2.9). Data that would end past the
/// last one is refused whole, before any of it is sent.
#[tokio::test]
async fn a_write_past_the_last_offset_sends_nothing() {
    let c = client(Behaviour::default());
    let fh = file_with(&c, b"contents").await;

    for (offset, len) in [(u32::MAX - 10, 11), (u32::MAX, 1), (u32::MAX - 20_000, 20_001)] {
        let refused = c.write_all(&fh, offset, &vec![1; len]).await.expect_err("too large");
        assert!(matches!(refused, Nfs2Error::TooLarge { limit } if limit == u32::MAX as usize), "{offset} + {len}: {refused:?}");
    }
    assert_eq!(c.transport().calls().len(), 0, "nothing was sent");

    // Data that ends at the last offset is the server's to refuse: it is
    // sent, at the offset given, and this server holds no file that long.
    assert_eq!(status(c.write_all(&fh, u32::MAX - 10, &[1; 10]).await), Nfs2Stat::Fbig);
    assert_eq!(calls_of(&c, "WRITE").iter().map(|call| (call.u32("offset"), call.bytes("data").len())).collect::<Vec<_>>(), [(u32::MAX - 10, 10)]);
    assert_eq!(c.read_file(&fh).await.expect("read"), b"contents");
}

/// The WRITEs are separate calls. One that fails ends the write and leaves
/// the ones before it in the file.
#[tokio::test]
async fn a_write_that_fails_part_way_keeps_what_was_written() {
    let c = client(Behaviour::default());
    let (fh, _) = c.create(&root(), "data", &mode(0o644)).await.expect("create");
    let bytes = content(20_000);
    c.transport().fail_rpc_in(2);
    let failed = c.write_all(&fh, 0, &bytes).await.expect_err("no reply to the second WRITE");
    assert!(matches!(failed, Nfs2Error::Rpc(Fault::NoReply)), "{failed:?}");
    assert_eq!(calls_of(&c, "WRITE").len(), 2, "no WRITE after the one that failed");
    assert_eq!(c.read_file(&fh).await.expect("read"), &bytes[..MAXDATA]);
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

/// A `filename` is bytes with no character set (RFC 1094 sec. 2.3.7). A name
/// that is not UTF-8 is created, listed, looked up, renamed, linked and
/// removed by its bytes, and those bytes are what reaches the server.
#[tokio::test]
async fn a_name_that_is_not_utf8_stays_usable() {
    let c = client(Behaviour::default());
    let name: &[u8] = b"caf\xe9\xff";
    let (created, _) = c.create(&root(), name, &mode(0o600)).await.expect("create");
    assert_eq!(c.transport().calls()[0].bytes("where.name"), name);

    let listing = c.list_dir(&root(), 100).await.expect("list");
    let entry = listing.entries.iter().find(|e| e.name == name).expect("the entry, by its bytes");
    assert_eq!(c.lookup(&root(), &entry.name).await.expect("lookup by the listed name").0, created);
    assert_eq!(c.lookup(&root(), name).await.expect("lookup").0, created);
    // The name as text is another name, and names nothing.
    assert_eq!(status(c.lookup(&root(), &String::from_utf8_lossy(name).into_owned()).await), Nfs2Stat::NoEnt);

    let (dir, _) = c.mkdir(&root(), b"d\xfe".as_slice(), &mode(0o755)).await.expect("mkdir");
    c.link(&created, &dir, b"\x80link".as_slice()).await.expect("link");
    assert_eq!(c.lookup_path(&root(), b"d\xfe/\x80link".as_slice()).await.expect("walk by bytes").0, created);
    c.rename(&root(), name, &dir, b"\xff\xfe".as_slice()).await.expect("rename");
    assert_eq!(status(c.lookup(&root(), name).await), Nfs2Stat::NoEnt);
    let inside = c.list_dir(&dir, 100).await.expect("list");
    assert_eq!(inside.entries.iter().map(|e| e.name.as_slice()).collect::<Vec<_>>(), [b".".as_slice(), b"..", b"\x80link", b"\xff\xfe"]);
    c.remove(&dir, b"\xff\xfe".as_slice()).await.expect("remove");
    c.remove(&dir, b"\x80link".as_slice()).await.expect("remove");
    c.rmdir(&root(), b"d\xfe".as_slice()).await.expect("rmdir");
    assert_eq!(listed(&c.list_dir(&root(), 100).await.expect("list").entries), [".", ".."]);
}

/// A `path` is bytes too (RFC 1094 sec. 2.3.8), and the server stores a
/// link's target without reading it (sec. 2.2.14).
#[tokio::test]
async fn a_link_target_that_is_not_utf8_is_kept() {
    let c = client(Behaviour::default());
    let target: &[u8] = b"/srv/\xe9t\xe9/\xff";
    c.symlink(&root(), b"l\xee".as_slice(), target, &Nfs2SetAttr::UNCHANGED).await.expect("symlink");
    let sent = &c.transport().calls()[0];
    assert_eq!((sent.bytes("from.name"), sent.bytes("to")), (b"l\xee".as_slice(), target));

    let (link, attrs) = c.lookup(&root(), b"l\xee".as_slice()).await.expect("lookup");
    assert_eq!((attrs.ftype, attrs.size as usize), (FType::Symlink, target.len()));
    assert_eq!(c.readlink_raw(&link).await.expect("readlink"), target);
    // As text, each byte that is not UTF-8 is U+FFFD: for display only.
    assert_eq!(c.readlink(&link).await.expect("readlink"), "/srv/\u{fffd}t\u{fffd}/\u{fffd}");
}

/// `lookup_path` sends each component as it is, one LOOKUP for each, and
/// skips the empty ones.
#[tokio::test]
async fn a_path_is_walked_component_by_component() {
    let c = client(Behaviour::default());
    let (a, _) = c.mkdir(&root(), "a", &mode(0o755)).await.expect("mkdir");
    let (b, _) = c.mkdir(&a, "b", &mode(0o755)).await.expect("mkdir");
    let (leaf, _) = c.create(&b, "leaf", &mode(0o644)).await.expect("create");
    c.transport().clear_calls();

    let (found, attrs) = c.lookup_path(&root(), "/a//b/leaf/").await.expect("walk");
    assert_eq!((found, attrs.ftype), (leaf, FType::Regular));
    // The attributes of the start, then the components that are not empty.
    assert_eq!(c.transport().procedures(), ["GETATTR", "LOOKUP", "LOOKUP", "LOOKUP"]);
    assert_eq!(calls_of(&c, "LOOKUP").iter().map(|call| call.bytes("name").to_vec()).collect::<Vec<_>>(), [b"a".to_vec(), b"b".to_vec(), b"leaf".to_vec()]);

    // `.` and `..` are names like any other, for the server to resolve
    // (RFC 1094 sec. 3.2).
    assert_eq!(c.lookup_path(&root(), "a/b/../b/./leaf").await.expect("walk").0, leaf);
    assert_eq!(c.lookup_path(&a, "b").await.expect("walk").0, b);
    // No component: the start itself, with its attributes.
    c.transport().clear_calls();
    let (start, attrs) = c.lookup_path(&root(), "").await.expect("walk");
    assert_eq!((start, attrs.ftype), (root(), FType::Directory));
    assert_eq!(c.transport().procedures(), ["GETATTR"]);

    assert_eq!(status(c.lookup_path(&root(), "a/missing/leaf").await), Nfs2Stat::NoEnt);
    assert_eq!(status(c.lookup_path(&root(), "a/b/leaf/under").await), Nfs2Stat::NotDir);
}

// ---------------------------------------------------------------------------
// Setting attributes
// ---------------------------------------------------------------------------

/// What SETATTR can set, to compare before and after one.
fn settable(a: &Nfs2FileAttr) -> [u32; 8] {
    [a.mode, a.uid, a.gid, a.size, a.atime.seconds, a.atime.useconds, a.mtime.seconds, a.mtime.useconds]
}

/// The eight words of the `sattr` a call carried under `at`, in the order
/// of RFC 1094 sec. 2.3.6.
fn sattr_sent(call: &Call, at: &str) -> [u32; 8] {
    ["mode", "uid", "gid", "size", "atime.seconds", "atime.useconds", "mtime.seconds", "mtime.useconds"].map(|field| call.u32(&format!("{at}.{field}")))
}

/// Every field -1 is "ignore every field" (RFC 1094 sec. 2.3.6): the request
/// carries eight words of all ones and the file is as it was.
#[tokio::test]
async fn setattr_with_nothing_set_changes_nothing() {
    let c = client(Behaviour::default());
    let fh = file_with(&c, b"contents").await;
    let before = c.getattr(&fh).await.expect("getattr");
    c.transport().clear_calls();

    let after = c.setattr(&fh, &Nfs2SetAttr::UNCHANGED).await.expect("setattr");
    assert_eq!(format!("{after:?}"), format!("{before:?}"));
    let sent = &c.transport().calls()[0];
    assert_eq!((sent.name, sent.bytes("file"), sattr_sent(sent, "attributes")), ("SETATTR", fh.0.as_slice(), [u32::MAX; 8]));
}

/// One field set goes out in that field's place with the rest -1, and comes
/// back changed with the rest as they were.
#[tokio::test]
async fn setattr_with_one_field_set_changes_only_that() {
    let c = client(Behaviour::default());
    let fh = file_with(&c, b"contents").await;
    let unchanged = Nfs2SetAttr::UNCHANGED;
    // The field's place among the eight words of `sattr`, and the words it
    // takes there.
    let cases = [
        (Nfs2SetAttr { mode: 0o4711, ..unchanged }, 0, vec![0o4711]),
        (Nfs2SetAttr { uid: 4242, ..unchanged }, 1, vec![4242]),
        (Nfs2SetAttr { gid: 2424, ..unchanged }, 2, vec![2424]),
        (Nfs2SetAttr { size: 3, ..unchanged }, 3, vec![3]),
        (Nfs2SetAttr { atime: Timeval { seconds: 21, useconds: 22 }, ..unchanged }, 4, vec![21, 22]),
        (Nfs2SetAttr { mtime: Timeval { seconds: 31, useconds: 32 }, ..unchanged }, 6, vec![31, 32]),
    ];
    for (set, place, words) in cases {
        let before = c.getattr(&fh).await.expect("getattr");
        c.transport().clear_calls();
        let after = c.setattr(&fh, &set).await.expect("setattr");

        let mut sent = [u32::MAX; 8];
        sent[place..place + words.len()].copy_from_slice(&words);
        assert_eq!(sattr_sent(&c.transport().calls()[0], "attributes"), sent, "{set:?}");

        let mut expected = settable(&before);
        expected[place..place + words.len()].copy_from_slice(&words);
        // The mode comes back with the file's type in it (RFC 1094
        // sec. 2.3.5); the type is not what was set.
        expected[0] = if place == 0 { 0o100_000 | words[0] } else { expected[0] };
        assert_eq!(settable(&after), expected, "{set:?}");
        assert_ne!(after.ctime, before.ctime, "{set:?}: a change of status moves ctime");
    }
    // The size that was set is the file's length now.
    assert_eq!(c.read_file(&fh).await.expect("read"), b"con");
    // A size of zero "means the file should be truncated".
    assert_eq!(c.setattr(&fh, &Nfs2SetAttr { size: 0, ..unchanged }).await.expect("setattr").size, 0);
}

/// CREATE, MKDIR and SYMLINK take the same `sattr`, the last thing in their
/// arguments, and what the caller gave is what goes out in each.
#[tokio::test]
async fn create_mkdir_and_symlink_carry_the_attributes_given() {
    let c = client(Behaviour::default());
    let set = Nfs2SetAttr { mode: 0o640, uid: 77, gid: 88, size: SATTR_UNCHANGED, atime: Timeval { seconds: 1, useconds: 2 }, mtime: Timeval { seconds: 3, useconds: 4 } };
    let (_, file) = c.create(&root(), "f", &set).await.expect("create");
    let (_, dir) = c.mkdir(&root(), "d", &set).await.expect("mkdir");
    c.symlink(&root(), "l", "f", &set).await.expect("symlink");
    let calls = c.transport().calls();
    assert_eq!(calls.iter().map(|call| call.name).collect::<Vec<_>>(), ["CREATE", "MKDIR", "SYMLINK"]);
    for call in &calls {
        assert_eq!(sattr_sent(call, "attributes"), [0o640, 77, 88, u32::MAX, 1, 2, 3, 4], "{}", call.name);
    }
    assert_eq!(settable(&file), [0o100_640, 77, 88, 0, 1, 2, 3, 4]);
    assert_eq!(settable(&dir)[..3], [0o040_640, 77, 88]);
    // "On UNIX servers the attributes are never used, since symbolic links
    // always have mode 0777" (RFC 1094 sec. 2.2.14).
    assert_eq!(c.lookup(&root(), "l").await.expect("lookup").1.mode, 0o120_777);

    // CREATE has no "only if it is not there" (RFC 1094 sec. 2.2.10): a file
    // that exists is the answer, and a size of zero empties it.
    let (fh, _) = c.lookup(&root(), "f").await.expect("lookup");
    c.write_all(&fh, 0, b"contents").await.expect("write");
    let (again, attrs) = c.create(&root(), "f", &Nfs2SetAttr { size: 0, ..Nfs2SetAttr::UNCHANGED }).await.expect("create");
    assert_eq!((again, attrs.size, attrs.uid), (fh, 0, 77));
}

/// NFSv2 has no way to ask for the server's clock; the convention is an
/// `mtime` whose `useconds` is 1,000,000. `Timeval::server_time` sends that,
/// with the caller's seconds, and a server that knows the convention answers
/// with its own time.
#[tokio::test]
async fn server_time_is_asked_for_with_a_million_microseconds() {
    let c = client(Behaviour::default());
    let fh = file_with(&c, b"contents").await;
    let before = c.getattr(&fh).await.expect("getattr");
    c.transport().clear_calls();

    let after = c.setattr(&fh, &Nfs2SetAttr { mtime: Timeval::server_time(77), ..Nfs2SetAttr::UNCHANGED }).await.expect("setattr");
    assert_eq!(sattr_sent(&c.transport().calls()[0], "attributes"), [u32::MAX, u32::MAX, u32::MAX, u32::MAX, u32::MAX, u32::MAX, 77, 1_000_000]);
    assert!(after.mtime.seconds > before.mtime.seconds && after.mtime.seconds > CLOCK_EPOCH, "{:?}", after.mtime);
    assert_eq!((after.mtime.useconds, after.atime), (CLOCK_USECONDS, after.mtime), "both times are the server's now");
}

// ---------------------------------------------------------------------------
// NFSPROC_ROOT
// ---------------------------------------------------------------------------

/// The reply to `NFSPROC_ROOT` is void in RFC 1094 sec. 2.2.4, and servers
/// that answer otherwise do not agree on how. Each shape `root` documents
/// is told from the others by its length.
#[tokio::test]
async fn root_reads_every_shape_of_reply() {
    let c = client(Behaviour::default());
    let handle = server::root();
    let status_then = |status: u32, handle: &[u8]| [status.to_be_bytes().as_slice(), handle].concat();

    // Void, as the RFC says.
    assert_eq!(c.root().await.expect("void"), None);
    // A status alone, whether it is an error or NFS_OK.
    for status in [13u32, 0] {
        c.transport().answer_root_with(&status.to_be_bytes());
        assert_eq!(c.root().await.expect("a status"), None, "status {status}");
    }
    // A bare handle.
    c.transport().answer_root_with(&handle);
    assert_eq!(c.root().await.expect("a handle"), Some(Nfs2FileHandle(handle)));
    // NFS_OK and a handle, like `diropres` without the attributes.
    c.transport().answer_root_with(&status_then(0, &handle));
    assert_eq!(c.root().await.expect("a status and a handle"), Some(Nfs2FileHandle(handle)));
    // A handle of all zeros names nothing, bare or after NFS_OK.
    c.transport().answer_root_with(&[0; 32]);
    assert_eq!(c.root().await.expect("a zero handle"), None);
    c.transport().answer_root_with(&status_then(0, &[0; 32]));
    assert_eq!(c.root().await.expect("a status and a zero handle"), None);
    // A handle after an error status is not one to use.
    c.transport().answer_root_with(&status_then(13, &handle));
    assert_eq!(c.root().await.expect("an error and a handle"), None);
    // A handle that is zero but for one byte, at either end, is a handle.
    for at in [0, 31] {
        let mut sparse = [0; 32];
        sparse[at] = 1;
        c.transport().answer_root_with(&sparse);
        assert_eq!(c.root().await.expect("a handle"), Some(Nfs2FileHandle(sparse)), "byte {at}");
    }

    // A length that is none of these is not a reply the client can read,
    // and it is the client's own decoder that says so, of a body longer than
    // any shape as much as of a shorter one.
    for len in [1, 8, 28, 33, 40, 104] {
        c.transport().answer_root_with(&vec![0x55; len]);
        let failed = c.root().await.expect_err("an unexplained length");
        assert!(matches!(failed, Nfs2Error::Rpc(Fault::Decode(_))), "{len} bytes: {failed:?}");
    }
    assert_eq!(c.transport().procedures(), ["ROOT"; 16]);

    // The handle the server gave away is the root's.
    c.transport().answer_root_with(&handle);
    let given = c.root().await.expect("a handle").expect("the root");
    assert_eq!(c.getattr(&given).await.expect("getattr").ftype, FType::Directory);
}

// ---------------------------------------------------------------------------
// File types
// ---------------------------------------------------------------------------

/// NFSv2 has no type for a FIFO (RFC 1094 sec. 2.3.2). A server sends one as
/// a character device whose device number is all ones, and `is_fifo` reads
/// the pair. Neither half alone makes a FIFO.
#[tokio::test]
async fn a_fifo_is_told_from_a_character_device() {
    let c = client(Behaviour::default());
    let fifo = Nfs2FileHandle(c.transport().plant(b"fifo", Planted::Fifo));
    let tty = Nfs2FileHandle(c.transport().plant(b"tty", Planted::CharDevice(0x0501)));
    let (file, _) = c.create(&root(), "file", &mode(0o644)).await.expect("create");

    let attrs = c.getattr(&fifo).await.expect("getattr");
    assert_eq!((attrs.ftype, attrs.rdev, attrs.mode), (FType::Character, NFS2_FIFO_DEV, 0o010_644));
    assert!(attrs.is_fifo());
    assert!(c.lookup(&root(), "fifo").await.expect("lookup").1.is_fifo(), "the same through LOOKUP");

    // A character device with a device number of its own.
    let attrs = c.getattr(&tty).await.expect("getattr");
    assert_eq!((attrs.ftype, attrs.rdev, attrs.mode), (FType::Character, 0x0501, 0o020_644));
    assert!(!attrs.is_fifo());
    // A regular file has the same all-ones device number and is no FIFO.
    let attrs = c.getattr(&file).await.expect("getattr");
    assert_eq!((attrs.ftype, attrs.rdev), (FType::Regular, NFS2_FIFO_DEV));
    assert!(!attrs.is_fifo());
    assert!(!c.getattr(&root()).await.expect("getattr").is_fifo());
}

// ---------------------------------------------------------------------------
// Failures
// ---------------------------------------------------------------------------

/// A status other than `NFS_OK` is the server's answer and arrives as
/// `Nfs2Error::Status` with the status the server sent.
#[tokio::test]
async fn a_refusal_carries_the_servers_status() {
    let c = client(Behaviour::default());
    let (dir, _) = c.mkdir(&root(), "dir", &mode(0o755)).await.expect("mkdir");
    let (file, _) = c.create(&dir, "file", &mode(0o644)).await.expect("create");
    c.symlink(&root(), "link", "dir", &Nfs2SetAttr::UNCHANGED).await.expect("symlink");

    // NFSERR_NOENT: no such name.
    let missing = c.lookup(&root(), "missing").await.expect_err("refused");
    assert_eq!(missing.status(), Some(Nfs2Stat::NoEnt));
    assert!(missing.is_not_found() && !missing.is_stale() && !missing.is_permission_denied());
    assert_eq!(missing.to_string(), "NFSv2 error: NFSERR_NOENT");
    assert!(std::error::Error::source(&missing).is_none(), "a status has no cause below it");
    assert_eq!(status(c.remove(&root(), "missing").await), Nfs2Stat::NoEnt);
    assert_eq!(status(c.rmdir(&root(), "missing").await), Nfs2Stat::NoEnt);
    assert_eq!(status(c.rename(&root(), "missing", &root(), "other").await), Nfs2Stat::NoEnt);

    // NFSERR_EXIST: the name is taken.
    assert_eq!(status(c.mkdir(&root(), "dir", &mode(0o755)).await), Nfs2Stat::Exist);
    assert_eq!(status(c.symlink(&root(), "link", "elsewhere", &Nfs2SetAttr::UNCHANGED).await), Nfs2Stat::Exist);
    assert_eq!(status(c.link(&file, &root(), "dir").await), Nfs2Stat::Exist);
    assert_eq!(status(c.create(&root(), "dir", &mode(0o644)).await), Nfs2Stat::Exist);
    assert_eq!(status(c.rename(&root(), "link", &root(), "dir").await), Nfs2Stat::Exist);

    // NFSERR_NOTDIR: "a non-directory in a directory operation".
    assert_eq!(status(c.lookup(&file, "under").await), Nfs2Stat::NotDir);
    assert_eq!(status(c.readdir(&file, 0, 4096).await), Nfs2Stat::NotDir);
    assert_eq!(status(c.list_dir(&file, 10).await), Nfs2Stat::NotDir);
    assert_eq!(status(c.rmdir(&dir, "file").await), Nfs2Stat::NotDir);
    assert_eq!(status(c.create(&file, "under", &mode(0o644)).await), Nfs2Stat::NotDir);

    // NFSERR_ISDIR: "a directory in a non-directory operation".
    assert_eq!(status(c.remove(&root(), "dir").await), Nfs2Stat::IsDir);
    assert_eq!(status(c.read(&dir, 0, 16).await), Nfs2Stat::IsDir);
    assert_eq!(status(c.read_file(&dir).await), Nfs2Stat::IsDir);
    assert_eq!(status(c.write(&dir, 0, b"x".to_vec()).await), Nfs2Stat::IsDir);
    assert_eq!(status(c.link(&dir, &root(), "again").await), Nfs2Stat::IsDir);

    // NFSERR_NOTEMPTY: the directory still has an entry.
    assert_eq!(status(c.rmdir(&root(), "dir").await), Nfs2Stat::NotEmpty);

    // A status of another procedure's own.
    assert_eq!(status(c.readlink(&file).await), Nfs2Stat::Nxio);
    assert_eq!(status(c.readlink_raw(&dir).await), Nfs2Stat::Nxio);
    assert_eq!(status(c.setattr(&file, &Nfs2SetAttr { size: u32::MAX - 1, ..Nfs2SetAttr::UNCHANGED }).await), Nfs2Stat::Fbig);

    // NFSERR_STALE: the handle names nothing, because the object is gone or
    // because the bytes were never a handle. NFSv2 has one status for both.
    c.remove(&dir, "file").await.expect("remove");
    let gone = c.getattr(&file).await.expect_err("refused");
    assert_eq!(gone.status(), Some(Nfs2Stat::Stale));
    assert!(gone.is_stale() && !gone.is_not_found() && !gone.is_permission_denied());
    assert_eq!(status(c.statfs(&file).await), Nfs2Stat::Stale);
    assert_eq!(status(c.read(&file, 0, 1).await), Nfs2Stat::Stale);
    assert_eq!(status(c.lookup_path(&file, "x").await), Nfs2Stat::Stale);
    assert_eq!(status(c.getattr(&Nfs2FileHandle([0x55; 32])).await), Nfs2Stat::Stale);
    // A handle that differs from a live one in its last byte only.
    let mut near = dir;
    near.0[31] ^= 1;
    assert_eq!(status(c.getattr(&near).await), Nfs2Stat::Stale);
    assert_eq!(status(c.getattr(&Nfs2FileHandle::from_bytes(&dir.0[..31])).await), Nfs2Stat::Stale);
    assert_eq!(c.getattr(&Nfs2FileHandle::from_bytes(&dir.0)).await.expect("getattr").ftype, FType::Directory);
}

/// A name the server will not let the caller use: `NFSERR_ACCES`, or
/// `NFSERR_PERM` from a server that says "not owner". Both are a denial.
#[tokio::test]
async fn a_denied_name_is_permission_denied() {
    for (refusal, expected) in [("NFSERR_ACCES", Nfs2Stat::Acces), ("NFSERR_PERM", Nfs2Stat::Perm)] {
        let c = client(Behaviour { refused_name: Some((b"secret", refusal)), ..Behaviour::default() });
        let (dir, _) = c.mkdir(&root(), "dir", &mode(0o755)).await.expect("mkdir");

        let denied = c.lookup(&root(), "secret").await.expect_err("refused");
        assert_eq!(denied.status(), Some(expected));
        assert!(denied.is_permission_denied() && !denied.is_not_found() && !denied.is_stale());
        assert_eq!(status(c.create(&dir, "secret", &mode(0o644)).await), expected);
        assert_eq!(status(c.mkdir(&dir, "secret", &mode(0o755)).await), expected);
        assert_eq!(status(c.remove(&dir, "secret").await), expected);
        assert_eq!(status(c.rmdir(&dir, "secret").await), expected);
        assert_eq!(status(c.symlink(&dir, "secret", "target", &Nfs2SetAttr::UNCHANGED).await), expected);
        assert_eq!(status(c.link(&dir, &root(), "secret").await), expected);
        assert_eq!(status(c.rename(&root(), "dir", &root(), "secret").await), expected);
        // The walk stops at the component that is denied.
        c.transport().clear_calls();
        assert_eq!(status(c.lookup_path(&root(), "dir/secret/below").await), expected);
        assert_eq!(c.transport().procedures(), ["GETATTR", "LOOKUP", "LOOKUP"]);
    }
}

/// A call that gets no reply is a transport failure and carries no status.
#[tokio::test]
async fn a_transport_failure_is_not_a_status() {
    let c = client(Behaviour::default());
    c.transport().fail_rpc_in(1);
    let failed = c.getattr(&root()).await.expect_err("no reply");
    assert!(matches!(failed, Nfs2Error::Rpc(Fault::NoReply)), "{failed:?}");
    assert_eq!(failed.status(), None);
    assert!(!failed.is_stale() && !failed.is_permission_denied() && !failed.is_not_found());
    assert_eq!(failed.to_string(), "connection reset");
    assert!(std::error::Error::source(&failed).is_some(), "the transport's error is the cause");
    // The connection is not the client's to give up on: the next call works.
    assert_eq!(c.getattr(&root()).await.expect("getattr").ftype, FType::Directory);

    // A failure in the middle of a walk and of a read ends them there.
    let (dir, _) = c.mkdir(&root(), "dir", &mode(0o755)).await.expect("mkdir");
    let (file, _) = c.create(&dir, "file", &mode(0o644)).await.expect("create");
    c.write_all(&file, 0, &content(20_000)).await.expect("write");
    c.transport().clear_calls();
    c.transport().fail_rpc_in(3);
    assert!(matches!(c.lookup_path(&root(), "dir/file").await, Err(Nfs2Error::Rpc(Fault::NoReply))));
    assert_eq!(c.transport().procedures(), ["GETATTR", "LOOKUP", "LOOKUP"]);
    c.transport().fail_rpc_in(2);
    assert!(matches!(c.read_file(&file).await, Err(Nfs2Error::Rpc(Fault::NoReply))));
    assert_eq!(calls_of(&c, "READ").len(), 2);
}

// ---------------------------------------------------------------------------
// The raw client
// ---------------------------------------------------------------------------

/// Each raw method, in the order of the RFC's table, reaches the procedure
/// of its name. A status that is not `NFS_OK` comes back in the result, as
/// data, and is not an error.
#[tokio::test]
async fn the_raw_client_returns_the_status_as_data() {
    let raw = Nfs2RawClient::new(Server::new(Behaviour::default()));
    let top = root();
    let named = |name: &str| DirOpArgs { dir: top, name: name.as_bytes().to_vec() };
    let unchanged = Nfs2SetAttr::UNCHANGED;

    raw.null().await.expect("NULL");
    let res = raw.getattr(&top).await.expect("GETATTR");
    assert_eq!((res.status, res.attrs.ftype), (Nfs2Stat::Ok, FType::Directory));
    let res = raw.setattr(&sattrargs { fh: top, attrs: mode(0o700) }).await.expect("SETATTR");
    assert_eq!((res.status, res.attrs.mode), (Nfs2Stat::Ok, 0o040_700));
    raw.root().await.expect("ROOT");
    assert_eq!(raw.lookup(&named("missing")).await.expect("LOOKUP").status, Nfs2Stat::NoEnt);
    let res = raw.readlink(&top).await.expect("READLINK");
    assert_eq!((res.status, res.data), (Nfs2Stat::Nxio, Vec::new()));
    let res = raw.read(&ReadArgs { file: top, offset: 0, count: 16, totalcount: 0 }).await.expect("READ");
    assert_eq!((res.status, res.data), (Nfs2Stat::IsDir, Vec::new()));
    raw.writecache().await.expect("WRITECACHE");
    assert_eq!(raw.write(&WriteArgs { file: top, beginoffset: 0, offset: 0, totalcount: 0, data: b"x".to_vec() }).await.expect("WRITE").status, Nfs2Stat::IsDir);
    let made = raw.create(&createargs { args: named("f"), attrs: mode(0o644) }).await.expect("CREATE");
    assert_eq!((made.status, made.attrs.ftype, made.attrs.mode), (Nfs2Stat::Ok, FType::Regular, 0o100_644));
    assert_eq!(raw.remove(&named("missing")).await.expect("REMOVE"), Nfs2Stat::NoEnt);
    assert_eq!(raw.rename(&renameargs { from: named("f"), to: named("g") }).await.expect("RENAME"), Nfs2Stat::Ok);
    assert_eq!(raw.link(&linkargs { fh: top, to: named("h") }).await.expect("LINK"), Nfs2Stat::IsDir);
    assert_eq!(raw.symlink(&symlinkargs { from: named("l"), target: b"g".to_vec(), attrs: unchanged }).await.expect("SYMLINK"), Nfs2Stat::Ok);
    assert_eq!(raw.mkdir(&createargs { args: named("g"), attrs: mode(0o755) }).await.expect("MKDIR").status, Nfs2Stat::Exist);
    assert_eq!(raw.rmdir(&named("g")).await.expect("RMDIR"), Nfs2Stat::NotDir);
    let page = raw.readdir(&ReaddirArgs { dir: top, cookie: 0, count: 4096 }).await.expect("READDIR");
    assert_eq!((page.status, listed(&page.entries), page.eof), (Nfs2Stat::Ok, vec![".".to_owned(), "..".to_owned(), "g".to_owned()], false));
    let fs = raw.statfs(&made.handle).await.expect("STATFS");
    assert_eq!((fs.status, [fs.tsize, fs.bsize, fs.blocks, fs.bfree, fs.bavail]), (Nfs2Stat::Ok, STATFS));
    assert_eq!(raw.transport().procedures(), procedure_table());

    // What succeeds comes back whole.
    let found = raw.lookup(&named("g")).await.expect("LOOKUP");
    assert_eq!((found.status, found.handle, found.attrs.fileid), (Nfs2Stat::Ok, made.handle, made.attrs.fileid));
    assert_eq!(raw.write(&WriteArgs { file: made.handle, beginoffset: 0, offset: 2, totalcount: 0, data: b"abc".to_vec() }).await.expect("WRITE").attrs.size, 5);
    let res = raw.read(&ReadArgs { file: made.handle, offset: 1, count: 16, totalcount: 0 }).await.expect("READ");
    assert_eq!((res.status, res.attrs.size, res.data), (Nfs2Stat::Ok, 5, b"\0abc".to_vec()));
    let link = raw.lookup(&named("l")).await.expect("LOOKUP").handle;
    let res = raw.readlink(&link).await.expect("READLINK");
    assert_eq!((res.status, res.data), (Nfs2Stat::Ok, b"g".to_vec()));

    // Any procedure number with any argument: here GETATTR by its number,
    // for a handle that names nothing.
    let res: AttrStatRes = raw.call_raw(1, &Nfs2FileHandle([0x55; 32])).await.expect("a reply");
    assert_eq!(res.status, Nfs2Stat::Stale);
    // Only a call without a reply is an error, and it is the transport's own.
    raw.transport().fail_rpc_in(1);
    assert!(matches!(raw.null().await, Err(Fault::NoReply)));
    // ROOT expects the RFC's void, and a server that sends a handle is not
    // read by the raw client.
    raw.transport().answer_root_with(&server::root());
    assert!(matches!(raw.root().await, Err(Fault::Unread(_))));
    assert_eq!(raw.into_transport().calls().len(), 26);
}
