//! Callbacks end to end: delegations granted and recalled, the
//! backchannel's own sequencing, and the NFSv4.0 callback path.

use std::sync::Arc;

use nfs_v4::cb::{CallbackDispatcher, CbEvent, CbState, DelegatedAttrs, DirNotification};
use nfs_v4::client::DirDelegationRequest;
use nfs_v4::wire::{OPEN4_SHARE_ACCESS_READ, WhyNoDelegation4};
use nfs_v4::wire_v41::{DelegClaim4, GetDirDelegation4, NOTIFY4_ADD_ENTRY, NOTIFY4_REMOVE_ENTRY, OPEN4_SHARE_ACCESS_WANT_NO_DELEG, OPEN4_SHARE_ACCESS_WANT_READ_DELEG, OPEN4_SHARE_ACCESS_WANT_WRITE_DELEG};
use nfs_v4::{MinorVersion, Nfs4Client, Nfs4Status, OpenDelegation4, OpenRequest, SpaceLimit4, Stateid4};
use onc_rpc_client::DirectTransport;
use onc_rpc_client::transport::tokio::TokioIo;

use super::{CB_PROGRAM, in_session, muxed, server};
use crate::mock::Delegate;
use crate::mock::{CbOutcome, MockServer, StateKind, W, k};

fn delegations(kind: &StateKind) -> bool {
    matches!(kind, StateKind::Deleg { .. } | StateKind::DirDeleg { .. })
}

/// The arguments of `CB_RECALL` for a delegation.
fn cb_recall(stateid: (u32, [u8; 12]), fh: &[u8]) -> (u32, Vec<u8>) {
    (k("OP_CB_RECALL"), W::new().stateid(stateid.0, &stateid.1).bool(false).opaque(fh).done())
}

/// Send the recalls the server owes, and return how the client answered.
async fn send_recalls(server: &MockServer) -> Vec<u32> {
    let owed = server.state().recalls();
    let mut statuses = Vec::new();
    for (clientid, fh, stateid) in owed {
        let session = server.state().backchannel_of(clientid).expect("a backchannel to recall on");
        statuses.push(server.callback(session, vec![cb_recall(stateid, &fh)]).await.reply().u32("status"));
    }
    statuses
}

/// The whole life of a delegation: granted with an open, recalled when
/// another client's open conflicts, returned, and the other open let in.
#[tokio::test]
async fn a_delegation_is_granted_recalled_and_returned() {
    let server = server();
    server.state().knobs.delegate = Delegate::Read;
    let holder = muxed(&server, MinorVersion::V41, "holder").await;
    let writer = muxed(&server, MinorVersion::V41, "writer").await;
    let etc = holder.client.lookup_fh(&["etc"]).await.unwrap();

    let owner = holder.client.state_owner("holder").await.unwrap();
    let (open, _) = holder.client.open_read(&owner, &etc, "motd").await.unwrap();
    let OpenDelegation4::Read(delegation) = &open.delegation else { panic!("expected a read delegation, got {:?}", open.delegation) };
    assert!(!delegation.recall);
    assert_eq!(delegation.permissions.who, "EVERYONE@");
    holder.events.hold_delegation(&delegation.stateid);
    // The delegation stateid reads the file as well as the open does.
    assert_eq!(holder.client.read_at(&open.fh, delegation.stateid, 0, 64).await.unwrap().0, b"welcome\n");

    // Another client wants to write: the server makes it wait, and recalls.
    let writer_owner = writer.client.state_owner("writer").await.unwrap();
    let err = writer.client.open_write(&writer_owner, &etc, "motd").await.expect_err("the delegation is in the way");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::Delay));
    assert_eq!(send_recalls(&server).await, [0]);

    // The holder hears of it and gives the delegation back.
    let event = holder.events.next_event().expect("the recall");
    let CbEvent::Recall { stateid, fh, truncate } = &event else { panic!("expected a recall, got {event:?}") };
    assert_eq!((stateid.other, fh.as_slice(), *truncate), (delegation.stateid.other, open.fh.as_slice(), false));
    assert!(holder.client.answer_callback(&event).await.unwrap());
    holder.events.release_delegation(stateid);
    assert_eq!(server.state().count_states(delegations), 0);
    assert_eq!(holder.client.read_at(&open.fh, delegation.stateid, 0, 1).await.expect_err("returned").nfs_status(), Some(Nfs4Status::BadStateid));

    // Now the writer gets in, and the holder's open is untouched.
    let (written, _) = writer.client.open_write(&writer_owner, &etc, "motd").await.unwrap();
    assert_eq!(holder.client.read_via_open(&open, 0, 64).await.unwrap().0, b"welcome\n");
    // With the file open for writing elsewhere, no delegation is offered.
    let (second, _) = holder.client.open_read(&holder.client.state_owner("second").await.unwrap(), &etc, "motd").await.unwrap();
    assert_eq!(second.delegation, OpenDelegation4::None);
    writer.client.close_file(&writer_owner, &written).await.unwrap();

    // A recall for a delegation the client does not hold is refused.
    let session = holder.client.session_id().unwrap();
    let reply = server.callback(session, vec![cb_recall((1, [0x99; 12]), &open.fh)]).await.reply();
    assert_eq!(reply.u32("status"), k("NFS4ERR_BAD_STATEID"));
    assert!(holder.events.next_event().is_none());
    server.assert_clean();
}

/// A write delegation makes the client the authority on the file's size
/// and change attribute; the server asks for them with `CB_GETATTR`.
#[tokio::test]
async fn a_write_delegation_answers_cb_getattr() {
    let server = server();
    server.state().knobs.delegate = Delegate::Write;
    let mux = muxed(&server, MinorVersion::V41, "writer").await;
    let session = mux.client.session_id().unwrap();
    let etc = mux.client.lookup_fh(&["etc"]).await.unwrap();
    let owner = mux.client.state_owner("writer").await.unwrap();
    let (open, _) = mux.client.open_rw(&owner, &etc, "motd").await.unwrap();
    let OpenDelegation4::Write(delegation) = &open.delegation else { panic!("expected a write delegation, got {:?}", open.delegation) };
    assert_eq!(delegation.space_limit, SpaceLimit4::Size(1 << 30));
    mux.events.hold_delegation(&delegation.stateid);

    // change (3) and size (4).
    let getattr = (k("OP_CB_GETATTR"), W::new().opaque(&open.fh).u32(1).u32((1 << 3) | (1 << 4)).done());
    // Before the client has said what its view is, it has none to give.
    let reply = server.callback(session, vec![getattr.clone()]).await.reply();
    assert_eq!(reply.u32("status"), k("NFS4ERR_BADHANDLE"));

    // The client has written 5,000 bytes it has not sent yet.
    mux.events.set_delegated_attrs(&open.fh, DelegatedAttrs { size: 5000, change: 77 });
    let reply = server.callback(session, vec![getattr.clone()]).await.reply();
    assert_eq!(reply.u32("status"), 0);
    assert_eq!(reply.bitmap("resarray[1].opcbgetattr.resok4.obj_attributes.attrmask"), [(1 << 3) | (1 << 4)]);
    assert_eq!(reply.bytes("resarray[1].opcbgetattr.resok4.obj_attributes.attr_vals"), [77u64.to_be_bytes(), 5000u64.to_be_bytes()].concat());

    mux.events.clear_delegated_attrs(&open.fh);
    mux.client.delegreturn(&open.fh, delegation.stateid).await.unwrap();
    mux.events.release_delegation(&delegation.stateid);
    assert_eq!(server.state().count_states(delegations), 0);
    server.assert_clean();
}

/// The backchannel has its own slot and sequence: a retransmitted callback
/// is answered again without being run again, and one out of order is
/// refused.
#[tokio::test]
async fn the_backchannel_runs_each_callback_once() {
    let server = server();
    let mux = muxed(&server, MinorVersion::V41, "client").await;
    let session = mux.client.session_id().unwrap();
    let conn = server.state().sessions[&session].back_conn.unwrap();
    let recall_any = || vec![(k("OP_CB_RECALL_ANY"), W::new().u32(3).u32(1).u32(0b11).done())];

    // CB_NULL: the client answers its callback program on the connection.
    assert!(matches!(server.cb_null(conn, CB_PROGRAM).await, CbOutcome::Reply(_)));
    assert!(matches!(server.cb_null(conn, CB_PROGRAM + 1).await, CbOutcome::NotExecuted(1)), "PROG_UNAVAIL for another program");

    let first = server.callback(session, recall_any()).await.reply();
    assert_eq!((first.u32("status"), first.count("resarray")), (0, 2));
    assert_eq!(mux.events.pending(), 1);
    // The same sequence ID again: the same answer, and nothing new queued.
    let again = server.callback_stepping(session, 0, recall_any()).await.reply();
    assert_eq!((again.u32("status"), again.count("resarray")), (0, 2));
    assert_eq!(mux.events.pending(), 1, "a retransmission is not run a second time");
    // Skipping ahead is refused, in CB_SEQUENCE itself.
    let skipped = server.callback_stepping(session, 5, recall_any()).await.reply();
    assert_eq!((skipped.u32("status"), skipped.count("resarray")), (k("NFS4ERR_SEQ_MISORDERED"), 1));
    assert_eq!(mux.events.pending(), 1);
    server.state().sessions.get_mut(&session).unwrap().cb_sequence -= 5;

    let Some(CbEvent::RecallAny { objects_to_keep, type_mask }) = mux.events.next_event() else { panic!("expected the recall") };
    assert_eq!((objects_to_keep, type_mask), (3, vec![0b11]));

    // In NFSv4.1 a callback must start with CB_SEQUENCE, and may have only
    // one.
    let bare = server.callback_raw(conn, CB_PROGRAM, 1, 0, recall_any()).await.reply();
    assert_eq!(bare.u32("status"), k("NFS4ERR_OP_NOT_IN_SESSION"));
    let sequence = W::new().raw(&session).u32(99).u32(0).u32(0).bool(false).u32(0).done();
    let twice = server.callback(session, vec![(k("OP_CB_SEQUENCE"), sequence)]).await.reply();
    assert_eq!(twice.u32("status"), k("NFS4ERR_SEQUENCE_POS"));
    // A session the client never told the dispatcher of.
    let other = W::new().raw(&[7; 16]).u32(1).u32(0).u32(0).bool(false).u32(0).done();
    let unknown = server.callback_raw(conn, CB_PROGRAM, 1, 0, vec![(k("OP_CB_SEQUENCE"), other)]).await.reply();
    assert_eq!(unknown.u32("status"), k("NFS4ERR_BADSESSION"));

    // The server asks for fewer slots; the client's table shrinks.
    let recall_slot = vec![(k("OP_CB_RECALL_SLOT"), W::new().u32(2).done())];
    assert_eq!(server.callback(session, recall_slot).await.reply().u32("status"), 0);
    let event = mux.events.next_event().expect("the slot recall");
    assert!(mux.client.answer_callback(&event).await.unwrap());
    assert_eq!(mux.client.session().unwrap().highest_usable_slot(), 2);
    // Ordinary calls carry on around all of this.
    assert!(!mux.client.get_root_fh().await.unwrap().is_empty());
    server.assert_clean();
}

#[tokio::test]
async fn delegations_are_asked_for_by_name() {
    let server = server();
    let mux = muxed(&server, MinorVersion::V41, "client").await;
    let client = &mux.client;
    let etc = client.lookup_fh(&["etc"]).await.unwrap();
    let motd = client.lookup_from_fh(&etc, &["motd"]).await.unwrap();
    let owner = client.state_owner("me").await.unwrap();

    // The server is handing none out, and says why to a client that asked.
    let (open, _) = client.open(&owner, &etc, OpenRequest::read("motd").want(OPEN4_SHARE_ACCESS_WANT_READ_DELEG)).await.unwrap();
    assert_eq!(open.delegation, OpenDelegation4::NoneExt { why: WhyNoDelegation4::Resource, will_notify: false });
    assert_eq!(open.share_access, OPEN4_SHARE_ACCESS_READ, "the want bits are a request, not part of the open");
    client.close_file(&owner, &open).await.unwrap();
    assert_eq!(client.want_delegation(&motd, OPEN4_SHARE_ACCESS_WANT_READ_DELEG, DelegClaim4::Fh).await.unwrap(), OpenDelegation4::NoneExt { why: WhyNoDelegation4::Resource, will_notify: false });

    server.state().knobs.delegate = Delegate::Write;
    // A client that wants none gets none, and is told it is by its choice.
    let (open, _) = client.open(&owner, &etc, OpenRequest::read_write("motd").want(OPEN4_SHARE_ACCESS_WANT_NO_DELEG)).await.unwrap();
    assert_eq!(open.delegation, OpenDelegation4::NoneExt { why: WhyNoDelegation4::NotWanted, will_notify: false });
    client.close_file(&owner, &open).await.unwrap();
    // Without opening the file at all.
    let OpenDelegation4::Write(write) = client.want_delegation(&motd, OPEN4_SHARE_ACCESS_WANT_WRITE_DELEG, DelegClaim4::Fh).await.unwrap() else { panic!("expected a write delegation") };
    client.delegreturn(&motd, write.stateid).await.unwrap();
    let OpenDelegation4::Read(read) = client.want_delegation(&motd, OPEN4_SHARE_ACCESS_WANT_READ_DELEG, DelegClaim4::Fh).await.unwrap() else { panic!("expected a read delegation") };

    // An open that claims the file by the delegation the client holds.
    let (by_delegation, _) = client.open(&owner, &etc, OpenRequest::read("motd").claim(nfs_v4::OpenClaim4::DelegateCur { delegate_stateid: read.stateid, file: "motd".into() })).await.unwrap();
    assert_eq!(client.read_via_open(&by_delegation, 0, 64).await.unwrap().0, b"welcome\n");
    let (by_fh, _) = client.open(&owner, &motd, OpenRequest::by_filehandle(OPEN4_SHARE_ACCESS_READ).claim(nfs_v4::OpenClaim4::DelegCurFh(read.stateid))).await.unwrap();
    assert_eq!(by_fh.stateid.other, by_delegation.stateid.other, "the same open, claimed by filehandle");
    let unknown = Stateid4 { seqid: 1, other: [5; 12] };
    let err = client.open(&owner, &motd, OpenRequest::by_filehandle(OPEN4_SHARE_ACCESS_READ).claim(nfs_v4::OpenClaim4::DelegCurFh(unknown))).await.expect_err("no such delegation");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::BadStateid));

    client.close_file(&owner, &by_fh).await.unwrap();
    client.delegreturn(&motd, read.stateid).await.unwrap();
    assert_eq!(server.state().count_states(delegations), 0);
    server.assert_clean();
}

/// A directory delegation: the server reports changes to the directory by
/// `CB_NOTIFY` for as long as the client holds it.
#[tokio::test]
async fn a_directory_delegation_notifies_of_changes() {
    let server = server();
    let mux = muxed(&server, MinorVersion::V41, "watcher").await;
    let client = &mux.client;
    let session = client.session_id().unwrap();
    let etc = client.lookup_fh(&["etc"]).await.unwrap();
    let request = DirDelegationRequest { notification_types: nfs_v4::attr::bitmap_of(&[NOTIFY4_REMOVE_ENTRY, NOTIFY4_ADD_ENTRY]), ..DirDelegationRequest::default() };

    assert_eq!(client.get_dir_delegation(&etc, request.clone()).await.unwrap(), GetDirDelegation4::Unavailable { will_signal_deleg_avail: false });
    server.state().knobs.dir_delegations = true;
    let GetDirDelegation4::Granted(delegation) = client.get_dir_delegation(&etc, request.clone()).await.unwrap() else { panic!("expected a directory delegation") };
    assert_eq!(nfs_v4::attr::bitmap_bits(&delegation.notification).collect::<Vec<_>>(), [NOTIFY4_REMOVE_ENTRY, NOTIFY4_ADD_ENTRY]);
    mux.events.hold_delegation(&delegation.stateid);
    // Not a directory: not delegable this way.
    let motd = client.lookup_from_fh(&etc, &["motd"]).await.unwrap();
    assert_eq!(client.get_dir_delegation(&motd, request).await.expect_err("a file").nfs_status(), Some(Nfs4Status::NotDir));

    // "motd" was removed: one notification, of one removal.
    let removed = W::new().str("motd").u32(0).u32(0).u64(2).done();
    let change = W::new().u32(1).u32(1 << NOTIFY4_REMOVE_ENTRY).opaque(&removed);
    let notify = W::new().stateid(delegation.stateid.seqid, &delegation.stateid.other).opaque(&etc).u32(1).raw(&change.0).done();
    assert_eq!(server.callback(session, vec![(k("OP_CB_NOTIFY"), notify)]).await.reply().u32("status"), 0);

    let Some(CbEvent::Notify { stateid, fh, changes }) = mux.events.next_event() else { panic!("expected the notification") };
    assert_eq!((stateid.other, fh.as_slice()), (delegation.stateid.other, etc.as_slice()));
    let decoded = changes[0].dir_changes().unwrap();
    let [DirNotification::RemoveEntry(entry)] = decoded.as_slice() else { panic!("one removal, got {decoded:?}") };
    assert_eq!((entry.old_entry.file.as_str(), entry.old_entry_cookie), ("motd", 2));

    client.delegreturn(&etc, delegation.stateid).await.unwrap();
    assert_eq!(server.state().count_states(delegations), 0);
    server.assert_clean();
}

/// NFSv4.0 has no backchannel: the server connects to the address
/// SETCLIENTID gave and names the client by the `callback_ident` it chose.
#[tokio::test]
async fn nfsv40_callbacks_arrive_on_a_connection_of_their_own() {
    let server = server();
    server.state().knobs.delegate = Delegate::Read;
    let client = super::direct(&server);
    let owner = client.establish_with_callback("v40-client", CB_PROGRAM, "tcp", "192.0.2.50.3.233", 7).await.unwrap();
    {
        // The server was told where and how to call back.
        let state = server.state();
        let told = state.clients40.values().next().expect("one client");
        assert_eq!((told.cb_program, told.cb_addr.as_str(), told.cb_ident, told.name.as_slice()), (CB_PROGRAM, "192.0.2.50.3.233", 7, b"v40-client".as_slice()));
    }
    let etc = client.lookup_fh(&["etc"]).await.unwrap();
    let (open, _) = client.open_read(&owner, &etc, "motd").await.unwrap();
    let OpenDelegation4::Read(delegation) = &open.delegation else { panic!("expected a read delegation, got {:?}", open.delegation) };
    // A delegation is returned through the file it is on.
    assert_eq!(client.delegreturn(&etc, delegation.stateid).await.expect_err("the wrong filehandle").nfs_status(), Some(Nfs4Status::BadStateid));

    // The callback connection: the server calls, the client answers.
    let events = Arc::new(CbState::new());
    let dispatcher = Arc::new(CallbackDispatcher::new(CB_PROGRAM, Arc::clone(&events)));
    dispatcher.add_callback_ident(7);
    events.hold_delegation(&delegation.stateid);
    let listener = Arc::new(DirectTransport::new(TokioIo::new(server.connect())));
    let conn = server.last_connection();
    listener.set_callback_service(Some(Arc::clone(&dispatcher) as Arc<dyn onc_rpc_client::CallbackService>)).await;
    let serving = Arc::clone(&listener);
    let answering = tokio::spawn(async move { while serving.serve_one().await.is_ok() {} });

    assert!(matches!(server.cb_null(conn, CB_PROGRAM).await, CbOutcome::Reply(_)));
    let recall = (k("OP_CB_RECALL"), W::new().stateid(delegation.stateid.seqid, &delegation.stateid.other).bool(false).opaque(&open.fh).done());
    // A callback_ident the client never registered is no client of its.
    let stranger = server.callback_raw(conn, CB_PROGRAM, 0, 8, vec![recall.clone()]).await;
    assert!(matches!(stranger, CbOutcome::Denied(1, 1)), "AUTH_ERROR, AUTH_BADCRED: {stranger:?}");
    assert_eq!(server.callback_raw(conn, CB_PROGRAM, 0, 7, vec![recall]).await.reply().u32("status"), 0);

    let event = events.next_event().expect("the recall");
    assert!(client.answer_callback(&event).await.unwrap());
    assert_eq!(server.state().count_states(delegations), 0);
    // NFSv4.1 callbacks have no place in an NFSv4.0 CB_COMPOUND.
    let slot = server.callback_raw(conn, CB_PROGRAM, 0, 7, vec![(k("OP_CB_RECALL_SLOT"), W::new().u32(1).done())]).await.reply();
    assert_eq!(slot.u32("status"), k("NFS4ERR_OP_ILLEGAL"));
    answering.abort();
    client.close_file(&owner, &open).await.unwrap();
    server.assert_clean();
}

/// A session opened without a backchannel gets no delegations: the server
/// could not recall them.
#[tokio::test]
async fn no_backchannel_no_delegation() {
    let server = server();
    server.state().knobs.delegate = Delegate::Read;
    let client: Nfs4Client<_> = in_session(&server, MinorVersion::V41).await;
    let owner = client.state_owner("me").await.unwrap();
    let etc = client.lookup_fh(&["etc"]).await.unwrap();
    let (open, _) = client.open_read(&owner, &etc, "motd").await.unwrap();
    assert_eq!(open.delegation, OpenDelegation4::None);
    client.close_file(&owner, &open).await.unwrap();
    server.assert_clean();
}
