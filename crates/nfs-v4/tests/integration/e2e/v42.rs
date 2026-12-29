//! NFSv4.2 end to end: sparse files, space reservation, server-side copy
//! and clone, I/O advice, and extended attributes.

use nfs_v4::attr::{Attr4, FATTR4_SIZE, FATTR4_SPACE_USED};
use nfs_v4::cb::{CbEvent, OffloadInfo4};
use nfs_v4::wire_v42::{ACCESS4_XALIST, ACCESS4_XAREAD, ACCESS4_XAWRITE, AppDataBlock4, CopyRequirements4, IO_ADVISE4_INIT_PROXIMITY, IO_ADVISE4_SEQUENTIAL, IO_ADVISE4_WILLNEED};
use nfs_v4::{AttrRequest, CopyOutcome, CopyRequest, DataContent4, Extent, Fattr4, MinorVersion, Nfs4Status, OpenRequest, ReadPlusContent, SetxattrOption4, StableHow4, Stateid4};

use super::{in_session, muxed, pattern, server};
use crate::mock::{MockServer, ROOT, StateKind, W, k};

/// A 20,480-byte file: data, an 8,192-byte hole, data, and a hole to the
/// end.
fn with_sparse_file() -> (MockServer, Vec<u8>) {
    let server = server();
    let mut expected = pattern(16_384);
    expected[4096..12_288].fill(0);
    expected.resize(20_480, 0);
    {
        let mut state = server.state();
        let id = state.fs.add_file(ROOT, "sparse", &pattern(16_384));
        state.fs.set_hole(id, 4096, 8192, true);
        state.fs.truncate(id, 20_480);
    }
    (server, expected)
}

#[tokio::test]
async fn holes_are_read_as_holes() {
    let (server, expected) = with_sparse_file();
    let client = in_session(&server, MinorVersion::V42).await;
    let sparse = client.lookup_fh(&["sparse"]).await.unwrap();

    let (segments, eof) = client.read_plus(&sparse, Stateid4::ANONYMOUS, 0, 65_536).await.unwrap();
    assert!(eof);
    assert_eq!(segments.len(), 4);
    assert_eq!(segments[0], ReadPlusContent::Data { offset: 0, data: pattern(4096) });
    assert_eq!(segments[1], ReadPlusContent::Hole { offset: 4096, length: 8192 });
    assert!(matches!(&segments[2], ReadPlusContent::Data { offset: 12_288, data } if data == &pattern(16_384)[12_288..]));
    assert_eq!(segments[3], ReadPlusContent::Hole { offset: 16_384, length: 4096 });

    // The same bytes as a plain READ would give.
    assert_eq!(client.read_sparse(&sparse, Stateid4::ANONYMOUS, 0, 65_536).await.unwrap(), (expected.clone(), true));
    assert_eq!(client.read_chunk(&sparse, 0, 65_536).await.unwrap(), (expected.clone(), true));
    // A read that ends inside the hole: the hole is described whole, the
    // bytes stop where they were asked to, and there is more.
    let (part, eof) = client.read_sparse(&sparse, Stateid4::ANONYMOUS, 0, 6000).await.unwrap();
    assert_eq!((part.as_slice(), eof), (&expected[..6000], false));
    // From the middle of the hole onward.
    assert_eq!(client.read_sparse(&sparse, Stateid4::ANONYMOUS, 5000, 65_536).await.unwrap(), (expected[5000..].to_vec(), true));
    server.assert_clean();
}

#[tokio::test]
async fn data_and_holes_are_found_by_seek() {
    let (server, _) = with_sparse_file();
    let client = in_session(&server, MinorVersion::V42).await;
    let sparse = client.lookup_fh(&["sparse"]).await.unwrap();
    let anon = Stateid4::ANONYMOUS;

    assert_eq!(client.seek(&sparse, anon, 0, DataContent4::Data).await.unwrap(), (false, 0));
    assert_eq!(client.seek(&sparse, anon, 0, DataContent4::Hole).await.unwrap(), (false, 4096));
    assert_eq!(client.seek(&sparse, anon, 5000, DataContent4::Data).await.unwrap(), (false, 12_288));
    assert_eq!(client.seek(&sparse, anon, 5000, DataContent4::Hole).await.unwrap(), (false, 5000), "already in one");
    assert_eq!(client.seek(&sparse, anon, 13_000, DataContent4::Hole).await.unwrap(), (false, 16_384));
    // No data after the last: Linux says so with NFS4ERR_NXIO.
    assert_eq!(client.seek(&sparse, anon, 17_000, DataContent4::Data).await.expect_err("no more data").nfs_status(), Some(Nfs4Status::Nxio));
    assert_eq!(client.seek(&sparse, anon, 99_999, DataContent4::Hole).await.expect_err("past the end").nfs_status(), Some(Nfs4Status::Nxio));

    let map = [Extent { offset: 0, length: 4096, is_data: true }, Extent { offset: 4096, length: 8192, is_data: false }, Extent { offset: 12_288, length: 4096, is_data: true }, Extent { offset: 16_384, length: 4096, is_data: false }];
    assert_eq!(client.data_extents(&sparse, anon).await.unwrap(), map);
    // The RFC's way of saying "no more data" gives the same map.
    server.state().knobs.seek_nxio = false;
    assert_eq!(client.seek(&sparse, anon, 17_000, DataContent4::Data).await.unwrap(), (true, 20_480));
    assert_eq!(client.data_extents(&sparse, anon).await.unwrap(), map);

    // A file with no holes is one extent; an empty file has none.
    let big = client.lookup_fh(&["data", "big"]).await.unwrap();
    assert_eq!(client.data_extents(&big, anon).await.unwrap(), [Extent { offset: 0, length: 200_000, is_data: true }]);
    let empty_file = server.state().fs.add_file(ROOT, "nothing", b"");
    let empty = crate::mock::State::mds_fh(empty_file);
    assert_eq!(client.data_extents(&empty, anon).await.unwrap(), []);
    server.assert_clean();
}

#[tokio::test]
async fn space_is_reserved_and_released() {
    let server = server();
    let client = in_session(&server, MinorVersion::V42).await;
    let owner = client.state_owner("me").await.unwrap();
    let data = client.lookup_fh(&["data"]).await.unwrap();
    let (open, _) = client.open_rw(&owner, &data, "big").await.unwrap();
    let usage = AttrRequest::of(&[FATTR4_SIZE, FATTR4_SPACE_USED]);
    let sizes = |attrs: nfs_v4::Fattr4Decoded| (attrs.size, attrs.other_attr(FATTR4_SPACE_USED).cloned());

    assert_eq!(sizes(client.getattr_request(&open.fh, usage.clone()).await.unwrap()), (Some(200_000), Some(Attr4::SpaceUsed(200_000))));
    // Punch a hole: the size stays, the space goes, the bytes read as zero.
    client.deallocate(&open.fh, open.stateid, 50_000, 100_000).await.unwrap();
    assert_eq!(sizes(client.getattr_request(&open.fh, usage.clone()).await.unwrap()), (Some(200_000), Some(Attr4::SpaceUsed(100_000))));
    assert_eq!(client.read_via_open(&open, 60_000, 16).await.unwrap().0, [0; 16]);
    assert_eq!(client.read_via_open(&open, 49_990, 10).await.unwrap().0, &pattern(200_000)[49_990..50_000]);
    // Reserve past the end: the file grows, and the space is its own.
    client.allocate(&open.fh, open.stateid, 190_000, 20_000).await.unwrap();
    assert_eq!(sizes(client.getattr_request(&open.fh, usage).await.unwrap()), (Some(210_000), Some(Attr4::SpaceUsed(110_000))));

    // Both change the file, so a read-only open may do neither.
    let (reader, _) = client.open(&client.state_owner("reader").await.unwrap(), &client.lookup_fh(&["etc"]).await.unwrap(), OpenRequest::read("motd")).await.unwrap();
    assert_eq!(client.deallocate(&reader.fh, reader.stateid, 0, 1).await.expect_err("read-only").nfs_status(), Some(Nfs4Status::Openmode));
    server.assert_clean();
}

#[tokio::test]
async fn files_are_copied_and_cloned_on_the_server() {
    let server = server();
    let client = in_session(&server, MinorVersion::V42).await;
    let owner = client.state_owner("me").await.unwrap();
    let data = client.lookup_fh(&["data"]).await.unwrap();
    let (src, _) = client.open_read(&owner, &data, "big").await.unwrap();
    let (dst, _) = client.open(&owner, &data, OpenRequest::create_new("copy", Fattr4::default())).await.unwrap();

    // The whole file.
    let outcome = client.copy(CopyRequest::whole_file(&src.fh, src.stateid, &dst.fh, dst.stateid)).await.unwrap();
    assert_eq!(outcome, CopyOutcome::Done { count: 200_000, committed: StableHow4::FileSync, writeverf: *b"wrverf01", requirements: CopyRequirements4 { consecutive: true, synchronous: true } });
    assert_eq!(server.file(&["data", "copy"]), pattern(200_000));

    // A range, to an offset.
    let mut part = CopyRequest::whole_file(&src.fh, src.stateid, &dst.fh, dst.stateid);
    (part.src_offset, part.dst_offset, part.count, part.synchronous) = (1000, 300_000, 500, true);
    assert!(matches!(client.copy(part).await.unwrap(), CopyOutcome::Done { count: 500, .. }));
    let copied = server.file(&["data", "copy"]);
    assert_eq!((copied.len(), &copied[300_000..]), (300_500, &pattern(200_000)[1000..1500]));
    assert_eq!(&copied[200_000..300_000], vec![0; 100_000].as_slice(), "the gap is a hole");

    // CLONE: the same bytes, by sharing.
    let (clone, _) = client.open(&owner, &data, OpenRequest::create_new("clone", Fattr4::default())).await.unwrap();
    client.clone_range(&src.fh, src.stateid, &clone.fh, clone.stateid, 0, 0, 0).await.unwrap();
    assert_eq!(server.file(&["data", "clone"]), pattern(200_000));

    // Neither writes through a read-only destination.
    let err = client.copy(CopyRequest::whole_file(&src.fh, src.stateid, &src.fh, src.stateid)).await.expect_err("destination opened for reading");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::Openmode));
    server.assert_clean();
}

/// A copy the server runs in the background: it says so, reports progress
/// when asked, and calls back when done.
#[tokio::test]
async fn a_background_copy_is_followed_to_its_end() {
    let server = server();
    server.state().knobs.async_copy = true;
    let mux = muxed(&server, MinorVersion::V42, "copier").await;
    let client = &mux.client;
    let owner = client.state_owner("me").await.unwrap();
    let data = client.lookup_fh(&["data"]).await.unwrap();
    let (src, _) = client.open_read(&owner, &data, "big").await.unwrap();
    let (dst, _) = client.open(&owner, &data, OpenRequest::create_new("copy", Fattr4::default())).await.unwrap();

    // Insisting on a synchronous copy: the server says what it can do.
    let mut request = CopyRequest::whole_file(&src.fh, src.stateid, &dst.fh, dst.stateid);
    request.synchronous = true;
    assert_eq!(client.copy(request.clone()).await.unwrap(), CopyOutcome::Unmet(CopyRequirements4 { consecutive: true, synchronous: false }));
    assert!(server.file(&["data", "copy"]).is_empty(), "nothing was copied");

    request.synchronous = false;
    let CopyOutcome::Started { copy_stateid, .. } = client.copy(request.clone()).await.unwrap() else { panic!("expected a background copy") };
    assert_eq!(client.offload_status(&dst.fh, copy_stateid).await.unwrap(), (0, None));

    // The server finishes and calls back with CB_OFFLOAD.
    let finished = server.state().finish_copies();
    assert_eq!(finished.len(), 1);
    let (session, fh, stateid, count) = finished[0].clone();
    let args = W::new().opaque(&fh).stateid(stateid.0, &stateid.1).u32(0).u32(0).u64(count).u32(k("FILE_SYNC4")).raw(b"wrverf01").done();
    let reply = server.callback(session, vec![(k("OP_CB_OFFLOAD"), args)]).await.reply();
    assert_eq!((reply.u32("status"), reply.count("resarray")), (0, 2));

    let Some(CbEvent::Offload { fh: told_fh, stateid: told, info: OffloadInfo4::Done(response) }) = mux.events.next_event() else { panic!("expected the offload result") };
    assert_eq!((told_fh, told.other, response.count, response.committed), (dst.fh.clone(), copy_stateid.other, 200_000, StableHow4::FileSync));
    assert_eq!(client.offload_status(&dst.fh, copy_stateid).await.unwrap(), (200_000, Some(Nfs4Status::Ok)));
    assert_eq!(server.file(&["data", "copy"]), pattern(200_000));

    // The result of a copy the client has not heard of yet -- the callback
    // overtook the COPY reply -- is kept: the server sends it once.
    let early = W::new().opaque(&fh).stateid(1, &[0x42; 12]).u32(0).u32(0).u64(1).u32(k("FILE_SYNC4")).raw(b"wrverf01").done();
    let reply = server.callback(session, vec![(k("OP_CB_OFFLOAD"), early)]).await.reply();
    assert_eq!(reply.u32("status"), 0);
    let Some(CbEvent::Offload { stateid: told, .. }) = mux.events.next_event() else { panic!("expected the early offload result") };
    assert_eq!(told.other, [0x42; 12]);

    // A second copy, cancelled before it is done.
    let CopyOutcome::Started { copy_stateid: second, .. } = client.copy(request).await.unwrap() else { panic!("expected a background copy") };
    client.offload_cancel(&dst.fh, second).await.unwrap();
    assert_eq!(client.offload_status(&dst.fh, second).await.expect_err("cancelled").nfs_status(), Some(Nfs4Status::BadStateid));
    assert_eq!(server.state().count_states(|kind| matches!(kind, StateKind::Copy { done: false, .. })), 0);
    server.assert_clean();
}

/// A copy between servers starts with COPY_NOTIFY at the source: the
/// stateid and addresses it returns are what the destination is given.
#[tokio::test]
async fn a_copy_between_servers_starts_with_copy_notify() {
    let server = server();
    let client = in_session(&server, MinorVersion::V42).await;
    let owner = client.state_owner("me").await.unwrap();
    let data = client.lookup_fh(&["data"]).await.unwrap();
    let (src, _) = client.open_read(&owner, &data, "big").await.unwrap();
    let (dst, _) = client.open(&owner, &data, OpenRequest::create_new("copy", Fattr4::default())).await.unwrap();

    let destination = nfs_v4::Netloc4::Name("destination.example".into());
    let notify = client.copy_notify(&src.fh, src.stateid, destination).await.unwrap();
    assert_eq!(notify.lease_time.seconds, 90);
    assert_ne!(notify.stateid.other, src.stateid.other, "a stateid of its own for the other server");
    let [nfs_v4::Netloc4::Netaddr(addr)] = notify.source_server.as_slice() else { panic!("expected one address, got {:?}", notify.source_server) };
    assert_eq!((addr.netid.as_str(), addr.to_socket_addr()), ("tcp", Some("192.0.2.9:2049".parse().unwrap())));

    // The mock is its own destination: what matters here is that the
    // request carries the source's stateid and addresses.
    let mut request = CopyRequest::whole_file(&src.fh, notify.stateid, &dst.fh, dst.stateid);
    request.source_server = notify.source_server;
    assert!(matches!(client.copy(request).await.unwrap(), CopyOutcome::Done { count: 200_000, .. }));
    assert_eq!(server.file(&["data", "copy"]), pattern(200_000));
    server.assert_clean();
}

#[tokio::test]
async fn advice_is_given_and_patterns_written() {
    let server = server();
    let client = in_session(&server, MinorVersion::V42).await;
    let owner = client.state_owner("me").await.unwrap();
    let data = client.lookup_fh(&["data"]).await.unwrap();
    let (open, _) = client.open(&owner, &data, OpenRequest::create_new("blocks", Fattr4::default())).await.unwrap();

    // The server says which hints it will act on.
    let taken = client.io_advise(&open.fh, open.stateid, 0, 1 << 20, &[IO_ADVISE4_SEQUENTIAL, IO_ADVISE4_WILLNEED, IO_ADVISE4_INIT_PROXIMITY]).await.unwrap();
    assert_eq!(taken, [IO_ADVISE4_SEQUENTIAL, IO_ADVISE4_WILLNEED]);

    // Four 512-byte blocks from offset 1024, each with "MARK" at byte 8.
    let adb = AppDataBlock4 { offset: 1024, block_size: 512, block_count: 4, reloff_blocknum: 0, block_num: 0, reloff_pattern: 8, pattern: b"MARK".to_vec() };
    let response = client.write_same(&open.fh, open.stateid, StableHow4::FileSync, adb).await.unwrap();
    assert_eq!((response.count, response.committed, response.callback_id), (2048, StableHow4::FileSync, None));
    let written = server.file(&["data", "blocks"]);
    assert_eq!(written.len(), 1024 + 2048);
    for block in 0..4 {
        let at = 1024 + block * 512;
        assert_eq!((&written[at..at + 8], &written[at + 8..at + 12], &written[at + 12..at + 16]), ([0; 8].as_slice(), b"MARK".as_slice(), [0; 4].as_slice()), "block {block}");
    }
    server.assert_clean();
}

#[tokio::test]
async fn extended_attributes_are_set_listed_and_removed() {
    let server = server();
    server.state().knobs.readdir_page = 16;
    let client = in_session(&server, MinorVersion::V42).await;
    let motd = client.lookup_fh(&["etc", "motd"]).await.unwrap();

    assert_eq!(client.listxattrs(&motd).await.unwrap(), [""; 0]);
    assert_eq!(client.getxattr(&motd, "origin").await.expect_err("none yet").nfs_status(), Some(Nfs4Status::NoXattr));
    // Replace needs something to replace; create needs nothing in the way.
    let err = client.setxattr(&motd, "origin", b"a", SetxattrOption4::Replace).await.expect_err("nothing to replace");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::NoXattr));
    let cinfo = client.setxattr(&motd, "origin", b"installer", SetxattrOption4::Create).await.unwrap();
    assert!(cinfo.after > cinfo.before, "the file changed");
    let err = client.setxattr(&motd, "origin", b"b", SetxattrOption4::Create).await.expect_err("already there");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::Exist));
    let _cinfo = client.setxattr(&motd, "origin", &[0, 159, 146, 150], SetxattrOption4::Replace).await.unwrap();
    assert_eq!(client.getxattr(&motd, "origin").await.unwrap(), [0, 159, 146, 150], "values are bytes, not text");
    let _cinfo = client.setxattr(&motd, "empty", b"", SetxattrOption4::Either).await.unwrap();
    assert_eq!(client.getxattr(&motd, "empty").await.unwrap(), [0u8; 0]);

    // More names than one reply holds.
    for i in 0..50 {
        let _cinfo = client.setxattr(&motd, &format!("k{i:02}"), b"v", SetxattrOption4::Either).await.unwrap();
    }
    let names = client.listxattrs(&motd).await.unwrap();
    assert_eq!(names.len(), 52);
    assert_eq!((names[0].as_str(), names[1].as_str(), names[51].as_str()), ("empty", "k00", "origin"));
    let (page, cookie, eof) = client.listxattrs_page(&motd, 0, 8192).await.unwrap();
    assert_eq!((page.len(), cookie, eof), (16, 16, false));
    // Room for no name at all.
    assert_eq!(client.listxattrs_page(&motd, 0, 16).await.expect_err("too small").nfs_status(), Some(Nfs4Status::TooSmall));

    let _cinfo = client.removexattr(&motd, "origin").await.unwrap();
    assert_eq!(client.removexattr(&motd, "origin").await.expect_err("gone").nfs_status(), Some(Nfs4Status::NoXattr));
    assert_eq!(client.listxattrs(&motd).await.unwrap().len(), 51);

    // The access bits for extended attributes exist from NFSv4.2.
    let want = ACCESS4_XAREAD | ACCESS4_XAWRITE | ACCESS4_XALIST;
    assert_eq!(client.access(&motd, want).await.unwrap(), (want, want));
    server.assert_clean();
}

/// An attribute's name is a `component4`, handled as file names are and
/// never interpreted (RFC 8276 sec. 8.1): one that is not UTF-8 is set,
/// listed, read and removed by its bytes.
#[tokio::test]
async fn an_extended_attribute_name_that_is_not_utf8_is_used_byte_for_byte() {
    const NAME: &[u8] = b"caf\xe9\xff";
    const SHOWN: &str = "caf\u{fffd}\u{fffd}";
    let server = server();
    let client = in_session(&server, MinorVersion::V42).await;
    let motd = client.lookup_fh(&["etc", "motd"]).await.unwrap();

    let _cinfo = client.setxattr(&motd, NAME, b"value", SetxattrOption4::Create).await.unwrap();
    assert_eq!(client.listxattrs_raw(&motd).await.unwrap(), [NAME]);
    assert_eq!(client.listxattrs(&motd).await.unwrap(), [SHOWN]);
    let (page, _cookie, eof) = client.listxattrs_page_raw(&motd, 0, 8192).await.unwrap();
    assert_eq!((page, eof), (vec![NAME.to_vec()], true));
    assert_eq!(client.getxattr(&motd, NAME).await.unwrap(), b"value");
    // The name as shown is another name, and the file has no such attribute.
    assert_eq!(client.getxattr(&motd, SHOWN).await.expect_err("the name as shown").nfs_status(), Some(Nfs4Status::NoXattr));
    let _cinfo = client.removexattr(&motd, NAME).await.unwrap();
    assert!(client.listxattrs_raw(&motd).await.unwrap().is_empty());
    server.assert_clean();
}
