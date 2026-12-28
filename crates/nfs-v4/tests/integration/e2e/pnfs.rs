//! Parallel NFS end to end: layouts from the metadata server, device
//! addresses, and I/O at the data servers.

use nfs_v4::cb::CbEvent;
use nfs_v4::client::{LayoutCommitRequest, LayoutGetRequest, LayoutStatsRequest};
use nfs_v4::pnfs::files::{FileLayout4, FileLayoutDsAddr4, StripeFh};
use nfs_v4::pnfs::flexfiles::{FfDataServerWcc4, FfIoErr4, FfIoStats4, FfLayoutReturn4, FfLayoutUpdate4, FfLayoutWcc4, FfMirrorWcc4};
use nfs_v4::pnfs::{DeviceAddrBody, LayoutBody};
use nfs_v4::wire_v41::{EXCHGID4_FLAG_USE_PNFS_DS, EXCHGID4_FLAG_USE_PNFS_MDS, LayoutReturnFile4};
use nfs_v4::wire_v42::{DeviceError4, IoInfo4};
use nfs_v4::{Fattr4, LayoutIoMode4, LayoutReturn4, LayoutType4, LayoutUpdate4, MinorVersion, Netaddr4, Nfs4Client, Nfs4Status, SessionParams, StableHow4, Stateid4};
use onc_rpc_client::DirectTransport;
use onc_rpc_client::transport::tokio::TokioIo;

use super::{Direct, in_session, muxed, pattern, server};
use crate::mock::{MockServer, StateKind, W, k};

fn layouts(kind: &StateKind) -> bool {
    matches!(kind, StateKind::Layout { .. })
}

/// A server that hands out layouts.
fn pnfs_server() -> MockServer {
    let server = server();
    server.state().knobs.layouts = true;
    server
}

/// Connect to the data server at `address`, as a device address gave it,
/// and open a session there as the same client `mds` is.
///
/// The mock says data server `i` is at 192.0.2.`i+1`; a real client would
/// dial the address.
async fn data_server(server: &MockServer, mds: &Direct, address: &Netaddr4) -> Direct {
    let std::net::SocketAddr::V4(v4) = address.to_socket_addr().expect("a usable address") else { panic!("an IPv4 address") };
    assert_eq!((address.netid.as_str(), v4.port()), ("tcp", 2049));
    let index = v4.ip().octets()[3] - 1;
    let client = Nfs4Client::new(DirectTransport::new(TokioIo::new(server.connect_ds(index))));
    let params = mds.session_params().expect("the metadata server's session").for_data_server();
    let id = client.exchange_id(&params).await.unwrap();
    assert_eq!(id.flags & EXCHGID4_FLAG_USE_PNFS_DS, EXCHGID4_FLAG_USE_PNFS_DS, "it says it is a data server");
    let _session = client.open_session(&params).await.unwrap();
    client
}

/// Fetch a file layout for `fh` and the device it names.
async fn file_layout(client: &Direct, fh: &[u8], iomode: LayoutIoMode4, stateid: Stateid4) -> (FileLayout4, FileLayoutDsAddr4, Stateid4) {
    let reply = client.layoutget(fh, LayoutGetRequest::whole_file(LayoutType4::NfsV41Files, iomode, stateid)).await.unwrap();
    let [segment] = reply.layouts.as_slice() else { panic!("one segment, got {:?}", reply.layouts) };
    assert_eq!((segment.offset, segment.length, segment.iomode), (0, u64::MAX, iomode));
    let LayoutBody::Files(layout) = segment.decode_body().unwrap() else { panic!("a file layout") };
    let DeviceAddrBody::Files(device) = client.device(layout.deviceid, LayoutType4::NfsV41Files).await.unwrap() else { panic!("a file-layout device") };
    (layout, device, reply.stateid)
}

/// Reads and writes go to the data servers the layout names, each stripe
/// unit to its own, under the filehandle the layout lists for it.
#[tokio::test]
async fn a_file_layout_sends_io_to_the_data_servers() {
    let server = pnfs_server();
    let mds = in_session(&server, MinorVersion::V41).await;
    let id = mds.exchange_id(&SessionParams::new("probe", MinorVersion::V41)).await.unwrap();
    assert_eq!(id.flags & EXCHGID4_FLAG_USE_PNFS_MDS, EXCHGID4_FLAG_USE_PNFS_MDS, "the server says it is a pNFS metadata server");
    let owner = mds.state_owner("me").await.unwrap();
    let data = mds.lookup_fh(&["data"]).await.unwrap();
    let (open, _) = mds.open_rw(&owner, &data, "big").await.unwrap();

    let (layout, device, layout_stateid) = file_layout(&mds, &open.fh, LayoutIoMode4::Rw, open.stateid).await;
    assert_eq!((layout.stripe_unit(), layout.is_dense(), layout.commit_through_mds()), (4096, false, false));
    assert_eq!((device.stripe_indices.as_slice(), device.multipath_ds_list.len(), layout.fh_list.len()), ([0, 1].as_slice(), 2, 2));
    let mut servers = Vec::new();
    for addresses in &device.multipath_ds_list {
        servers.push(data_server(&server, &mds, &addresses[0]).await);
    }

    // Read the whole file, stripe unit by stripe unit.
    let mut read = Vec::new();
    while read.len() < 200_000 {
        let place = layout.locate(&device, read.len() as u64).unwrap();
        let StripeFh::Listed(fh) = place.fh else { panic!("the layout lists a filehandle per data server") };
        let want = place.remaining_in_stripe_unit.min(200_000 - read.len() as u64) as u32;
        let (bytes, _eof) = servers[place.ds_index as usize].read_at(fh, open.stateid, place.ds_offset, want).await.unwrap();
        assert_eq!(bytes.len() as u32, want, "at {}", read.len());
        read.extend(bytes);
    }
    assert_eq!(read, pattern(200_000));

    // The data servers enforce the layout: a stripe unit is on one of them
    // only, and the metadata server's filehandle means nothing there.
    let first = layout.locate(&device, 0).unwrap();
    let StripeFh::Listed(first_fh) = first.fh else { panic!("listed") };
    let wrong = &servers[1 - first.ds_index as usize];
    assert_eq!(wrong.read_at(&layout.fh_list[1 - first.ds_index as usize], open.stateid, 0, 16).await.expect_err("not this server's stripe").nfs_status(), Some(Nfs4Status::PnfsIoHole));
    assert_eq!(servers[first.ds_index as usize].read_at(&open.fh, open.stateid, 0, 16).await.expect_err("the wrong kind of handle").nfs_status(), Some(Nfs4Status::BadHandle));
    assert_eq!(wrong.read_at(first_fh, open.stateid, 0, 16).await.expect_err("another server's handle").nfs_status(), Some(Nfs4Status::BadHandle));
    // A data server does I/O and nothing else.
    assert_eq!(servers[0].lookup_fh(&["etc"]).await.expect_err("no namespace on a data server").nfs_status(), Some(Nfs4Status::NotSupp));

    // Write across a stripe boundary and past the end of the file.
    let payload: Vec<u8> = (0..10_000u32).map(|i| (i % 7) as u8 + 100).collect();
    let (start, mut done) = (196_000u64, 0usize);
    while done < payload.len() {
        let place = layout.locate(&device, start + done as u64).unwrap();
        let StripeFh::Listed(fh) = place.fh else { panic!("listed") };
        let take = (place.remaining_in_stripe_unit as usize).min(payload.len() - done);
        let (count, committed, _verf) = servers[place.ds_index as usize].write_at(fh, open.stateid, place.ds_offset, StableHow4::Unstable, &payload[done..done + take]).await.unwrap();
        assert_eq!((count as usize, committed), (take, StableHow4::Unstable));
        done += take;
    }
    // COMMIT goes where the layout says: here, to the data servers.
    for (index, ds) in servers.iter().enumerate() {
        let _verf = ds.commit(&layout.fh_list[index], 0, 0).await.unwrap();
    }
    // The metadata server learns the new size from LAYOUTCOMMIT.
    let commit = LayoutCommitRequest { offset: start, length: payload.len() as u64, reclaim: false, stateid: layout_stateid, last_write_offset: Some(start + payload.len() as u64 - 1), time_modify: None, layoutupdate: LayoutUpdate4::empty(LayoutType4::NfsV41Files) };
    assert_eq!(mds.layoutcommit(&open.fh, commit.clone()).await.unwrap(), Some(206_000));
    assert_eq!(mds.layoutcommit(&open.fh, commit).await.unwrap(), None, "the size did not change again");
    let on_server = server.file(&["data", "big"]);
    assert_eq!((on_server.len(), &on_server[196_000..]), (206_000, payload.as_slice()));
    assert_eq!(mds.getattr(&open.fh).await.unwrap().size, Some(206_000));

    // Give the layout back.
    let what = LayoutReturn4::File(LayoutReturnFile4 { offset: 0, length: u64::MAX, stateid: layout_stateid, body: Vec::new() });
    assert_eq!(mds.layoutreturn(Some(&open.fh), LayoutType4::NfsV41Files, LayoutIoMode4::Any, what, false).await.unwrap(), None);
    assert_eq!(server.state().count_states(layouts), 0);
    server.assert_clean();
}

#[tokio::test]
async fn devices_are_described_whatever_their_size() {
    let server = pnfs_server();
    {
        let mut state = server.state();
        state.knobs.device_padding = 400;
        state.knobs.getdevicelist = true;
    }
    let client = in_session(&server, MinorVersion::V41).await;
    let root = client.get_root_fh().await.unwrap();
    let before = server.state().log.len();

    // 402 addresses do not fit in 512 bytes; the client asks again with the
    // size the server names.
    let (address, notifications) = client.getdeviceinfo([0xD1; 16], LayoutType4::NfsV41Files, 512, &nfs_v4::attr::bitmap_of(&[1, 2, 9])).await.unwrap();
    let DeviceAddrBody::Files(device) = address.decode_body().unwrap() else { panic!("a file-layout device") };
    assert_eq!((device.stripe_indices.len(), device.multipath_ds_list.len()), (2, 402));
    assert_eq!(nfs_v4::attr::bitmap_bits(&notifications).collect::<Vec<_>>(), [1, 2], "the notifications the server will send, of those asked");
    let statuses: Vec<u32> = server.state().log[before..].iter().map(|c| c.status).collect();
    assert_eq!(statuses, [k("NFS4ERR_TOOSMALL"), 0]);

    assert_eq!(client.getdeviceinfo([0x00; 16], LayoutType4::NfsV41Files, 0, &[]).await.expect_err("no such device").nfs_status(), Some(Nfs4Status::NoEnt));
    // The device IDs in use, paged.
    assert_eq!(client.device_list(&root, LayoutType4::NfsV41Files).await.unwrap(), [[0xD1; 16], [0xFF; 16]]);
    let (page, cookie, _verf, eof) = client.getdevicelist(&root, LayoutType4::NfsV41Files, 1, 0, [0; 8]).await.unwrap();
    assert_eq!((page, cookie, eof), (vec![[0xD1; 16]], 1, false));
    // RFC 8881 dropped the operation; a server that follows it says so.
    server.state().knobs.getdevicelist = false;
    assert_eq!(client.device_list(&root, LayoutType4::NfsV41Files).await.expect_err("not supported").nfs_status(), Some(Nfs4Status::NotSupp));
    server.assert_clean();
}

#[tokio::test]
async fn layouts_are_refused_and_recalled_on_close() {
    let server = server();
    let client = in_session(&server, MinorVersion::V41).await;
    let owner = client.state_owner("me").await.unwrap();
    let data = client.lookup_fh(&["data"]).await.unwrap();
    let (open, _) = client.open_read(&owner, &data, "big").await.unwrap();
    let request = |layout_type| LayoutGetRequest::whole_file(layout_type, LayoutIoMode4::Read, open.stateid);

    // A server that is not a pNFS server has no layouts.
    let err = client.layoutget(&open.fh, request(LayoutType4::NfsV41Files)).await.expect_err("no layouts here");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::LayoutUnavailable));
    {
        let mut state = server.state();
        state.knobs.layouts = true;
        state.knobs.return_on_close = true;
        state.knobs.commit_through_mds = true;
    }
    let err = client.layoutget(&open.fh, request(LayoutType4::BlockVolume)).await.expect_err("not a type this server has");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::UnknownLayoutType));
    let mut any = request(LayoutType4::NfsV41Files);
    any.iomode = LayoutIoMode4::Any;
    assert_eq!(client.layoutget(&open.fh, any).await.expect_err("ANY is for returns").nfs_status(), Some(Nfs4Status::Inval));
    let bogus = LayoutGetRequest::whole_file(LayoutType4::NfsV41Files, LayoutIoMode4::Read, Stateid4 { seqid: 1, other: [3; 12] });
    assert_eq!(client.layoutget(&open.fh, bogus).await.expect_err("no such stateid").nfs_status(), Some(Nfs4Status::BadStateid));

    let reply = client.layoutget(&open.fh, request(LayoutType4::NfsV41Files)).await.unwrap();
    assert!(reply.return_on_close);
    let LayoutBody::Files(layout) = reply.layouts[0].decode_body().unwrap() else { panic!("a file layout") };
    assert!(layout.commit_through_mds(), "the layout says COMMIT goes to the metadata server");
    // Asking again with the layout stateid extends the same layout.
    let mut more = request(LayoutType4::NfsV41Files);
    more.stateid = reply.stateid;
    let again = client.layoutget(&open.fh, more).await.unwrap();
    assert_eq!((again.stateid.other, again.stateid.seqid), (reply.stateid.other, reply.stateid.seqid + 1));

    // Return-on-close: closing the file gives the layout up with it.
    assert_eq!(server.state().count_states(layouts), 1);
    client.close_file(&owner, &open).await.unwrap();
    assert_eq!(server.state().count_states(layouts), 0);
    server.assert_clean();
}

/// A flexible-files layout: the data server, the filehandle and the
/// stateid to use there all come from the layout, and what goes wrong at
/// the data server is reported back with the return.
#[tokio::test]
async fn a_flexible_files_layout_is_used_and_reported_on() {
    let server = pnfs_server();
    let mds = in_session(&server, MinorVersion::V42).await;
    let owner = mds.state_owner("me").await.unwrap();
    let data = mds.lookup_fh(&["data"]).await.unwrap();
    let (open, _) = mds.open_rw(&owner, &data, "big").await.unwrap();

    let reply = mds.layoutget(&open.fh, LayoutGetRequest::whole_file(LayoutType4::FlexFiles, LayoutIoMode4::Rw, open.stateid)).await.unwrap();
    let LayoutBody::FlexFiles(layout) = reply.layouts[0].decode_body().unwrap() else { panic!("a flexible-files layout") };
    assert_eq!((layout.stripe_unit, layout.mirrors.len()), (4096, 1));
    let (_, mirror) = layout.most_efficient_mirror().unwrap();
    let [ds] = mirror.data_servers.as_slice() else { panic!("one data server") };
    assert_eq!((ds.user.as_str(), ds.group.as_str(), ds.stateid.other), ("1000", "1000", open.stateid.other));
    let DeviceAddrBody::FlexFiles(device) = mds.device(ds.deviceid, LayoutType4::FlexFiles).await.unwrap() else { panic!("a flexible-files device") };
    let [version] = device.versions.as_slice() else { panic!("one version") };
    assert_eq!((version.version, version.minorversion, version.tightly_coupled), (4, 1, true));

    // I/O at the data server, with the layout's filehandle and stateid.
    let storage = data_server(&server, &mds, &device.netaddrs[0]).await;
    let fh = ds.fh_for_version(0).unwrap();
    let (bytes, _) = storage.read_at(fh, ds.stateid, 100_000, 9000).await.unwrap();
    assert_eq!(bytes, &pattern(200_000)[100_000..109_000]);
    let (count, _, _) = storage.write_at(fh, ds.stateid, 0, StableHow4::FileSync, b"flex").await.unwrap();
    assert_eq!((count, &server.file(&["data", "big"])[..4]), (4, b"flex".as_slice()));

    // What the client saw at the data server, told to the metadata server:
    // statistics and errors by their own operations...
    let io = |count, bytes| IoInfo4 { count, bytes };
    mds.layoutstats(&open.fh, LayoutStatsRequest { offset: 0, length: u64::MAX, stateid: reply.stateid, read: io(1, 9000), write: io(1, 4), deviceid: ds.deviceid, layoutupdate: LayoutUpdate4::empty(LayoutType4::FlexFiles) }).await.unwrap();
    let failure = DeviceError4 { deviceid: ds.deviceid, status: Nfs4Status::Io.as_u32(), opnum: nfs_v4::ops::OP_WRITE };
    mds.layouterror(&open.fh, 4096, 4096, reply.stateid, vec![failure]).await.unwrap();
    // ...attributes after the write (RFC 9766)...
    let wcc = FfLayoutWcc4 { mirrors: vec![FfMirrorWcc4 { data_servers: vec![FfDataServerWcc4 { deviceid: ds.deviceid, stateid: ds.stateid, fh_vers: ds.fh_vers.clone(), attributes: Fattr4::default() }] }] };
    mds.layout_wcc(&open.fh, reply.stateid, LayoutType4::FlexFiles, wcc.encode_body().unwrap()).await.unwrap();
    // ...and both again in the body of the return.
    let latency =
        nfs_v4::pnfs::flexfiles::FfIoLatency4 { ops_requested: 1, bytes_requested: 4, ops_completed: 1, bytes_completed: 4, bytes_not_delivered: 0, total_busy_time: nfs_v4::NfsTime4 { seconds: 0, nseconds: 5000 }, aggregate_completion_time: nfs_v4::NfsTime4 { seconds: 0, nseconds: 5000 } };
    let update = FfLayoutUpdate4 { addr: device.netaddrs[0].clone(), fhandle: fh.to_vec(), read: latency, write: latency, duration: nfs_v4::NfsTime4 { seconds: 1, nseconds: 0 }, local: false };
    let report = FfLayoutReturn4 {
        ioerr_report: vec![FfIoErr4 { offset: 4096, length: 4096, stateid: reply.stateid, errors: vec![failure] }],
        iostats_report: vec![FfIoStats4 { offset: 0, length: u64::MAX, stateid: reply.stateid, read: io(1, 9000), write: io(1, 4), deviceid: ds.deviceid, layoutupdate: update }],
    };
    let body = report.encode_body().unwrap();
    // A client whose layout stateid is gone -- the metadata server
    // restarted -- still reports, under the anonymous stateid (RFC 9737).
    let orphaned = LayoutReturn4::File(LayoutReturnFile4 { offset: 0, length: u64::MAX, stateid: Stateid4::ANONYMOUS, body: body.clone() });
    assert_eq!(mds.layoutreturn(Some(&open.fh), LayoutType4::FlexFiles, LayoutIoMode4::Any, orphaned, false).await.unwrap(), None);
    assert_eq!(server.state().count_states(layouts), 1, "the layout itself was not returned by that");
    let returned = LayoutReturn4::File(LayoutReturnFile4 { offset: 0, length: u64::MAX, stateid: reply.stateid, body });
    assert_eq!(mds.layoutreturn(Some(&open.fh), LayoutType4::FlexFiles, LayoutIoMode4::Any, returned, false).await.unwrap(), None);

    let state = server.state();
    assert_eq!(state.count_states(layouts), 0);
    assert_eq!(state.reports, ["LAYOUTSTATS read 1/9000 write 1/4", "LAYOUTERROR at 4096+4096: status 5 on op 38", "LAYOUT_WCC for 1 mirrors", "LAYOUTRETURN flex-files: 1 error reports, 1 statistics reports", "LAYOUTRETURN flex-files: 1 error reports, 1 statistics reports",]);
    drop(state);
    server.assert_clean();
}

/// The server recalls a layout over the backchannel; the client gives it
/// back.
#[tokio::test]
async fn a_recalled_layout_is_returned() {
    let server = pnfs_server();
    let mux = muxed(&server, MinorVersion::V41, "layout-holder").await;
    let client = &mux.client;
    let session = client.session_id().unwrap();
    let owner = client.state_owner("me").await.unwrap();
    let data = client.lookup_fh(&["data"]).await.unwrap();
    let (open, _) = client.open_read(&owner, &data, "big").await.unwrap();
    let reply = client.layoutget(&open.fh, LayoutGetRequest::whole_file(LayoutType4::NfsV41Files, LayoutIoMode4::Read, open.stateid)).await.unwrap();
    let recall = |fh: &[u8]| W::new().u32(k("LAYOUT4_NFSV4_1_FILES")).u32(k("LAYOUTIOMODE4_ANY")).bool(false).u32(k("LAYOUTRECALL4_FILE")).opaque(fh).u64(0).u64(u64::MAX).stateid(reply.stateid.seqid, &reply.stateid.other).done();

    // A recall of a layout the client does not say it holds is refused.
    let answer = server.callback(session, vec![(k("OP_CB_LAYOUTRECALL"), recall(&open.fh))]).await.reply();
    assert_eq!(answer.u32("status"), k("NFS4ERR_NOMATCHING_LAYOUT"));

    mux.events.hold_layout(&open.fh);
    let answer = server.callback(session, vec![(k("OP_CB_LAYOUTRECALL"), recall(&open.fh))]).await.reply();
    assert_eq!(answer.u32("status"), 0);
    let event = mux.events.next_event().expect("the recall");
    assert!(matches!(&event, CbEvent::LayoutRecall { layout_type: LayoutType4::NfsV41Files, .. }), "{event:?}");
    assert!(client.answer_callback(&event).await.unwrap(), "a recall is answered by returning");
    mux.events.release_layout(&open.fh);
    assert_eq!(server.state().count_states(layouts), 0);

    // A recall of everything: one LAYOUTRETURN with no filehandle.
    let reply = client.layoutget(&open.fh, LayoutGetRequest::whole_file(LayoutType4::NfsV41Files, LayoutIoMode4::Read, open.stateid)).await.unwrap();
    assert_eq!(reply.layouts.len(), 1);
    mux.events.hold_layout(&open.fh);
    let all = W::new().u32(k("LAYOUT4_NFSV4_1_FILES")).u32(k("LAYOUTIOMODE4_ANY")).bool(false).u32(k("LAYOUTRECALL4_ALL")).done();
    assert_eq!(server.callback(session, vec![(k("OP_CB_LAYOUTRECALL"), all)]).await.reply().u32("status"), 0);
    let event = mux.events.next_event().expect("the recall");
    assert!(client.answer_callback(&event).await.unwrap());
    assert_eq!(server.state().count_states(layouts), 0);
    assert_eq!(server.state().ops_seen().last().unwrap(), &["SEQUENCE", "LAYOUTRETURN"]);
    server.assert_clean();
}
