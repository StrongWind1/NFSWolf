//! NFSv4.1 and 4.2 sessions end to end: the handshake, slots, the reply
//! cache, and recovery.

use std::sync::Arc;

use nfs_v4::ssv::{Ssv, SsvCipher, SsvHash};
use nfs_v4::wire_v41::{ChannelDirFromClient4, ChannelDirFromServer4, EXCHGID4_FLAG_USE_NON_PNFS, SECINFO_STYLE4_CURRENT_FH, SECINFO_STYLE4_PARENT, SsvSpParms4, StateProtect4A, StateProtect4R, StateProtectOps4};
use nfs_v4::{ArgOp, DataContent4, LockType4, MinorVersion, Nfs4Error, Nfs4Status, SessionParams, SessionRecovery, StableHow4, Stateid4};

use super::{CB_PROGRAM, Fault, direct, faulty, in_session, muxed, server};
use crate::mock::StateKind;

/// The operations of the COMPOUNDs the server has run since `from`.
fn ops_since(server: &crate::mock::MockServer, from: usize) -> Vec<Vec<String>> {
    server.state().log[from..].iter().map(|c| c.ops.iter().map(|op| op.trim_start_matches("OP_").to_owned()).collect()).collect()
}

/// In a session a READDIR page is kept under the reply size the session
/// allows, whatever the caller asks for (RFC 8881 sec. 18.36.3,
/// `ca_maxresponsesize`): beside it the COMPOUND carries SEQUENCE, the
/// attributes and the parent.
#[tokio::test]
async fn a_readdir_page_fits_the_sessions_largest_reply() {
    let server = server();
    let client = direct(&server);
    let session = client.open_session(&SessionParams::new("e2e-client", MinorVersion::V41)).await.expect("open a session");
    let limit = session.fore_chan().maxresponsesize;
    let root = client.get_root_fh().await.unwrap();
    let listing = client.list_dir_around(&root, u32::MAX).await.unwrap();
    assert!(!listing.entries.is_empty());
    let asked = *server.state().readdir_maxcounts.last().expect("a READDIR ran");
    assert!(asked < limit && asked >= limit - 16_384, "asked for {asked} in a session that allows replies of {limit}");
    // With no session there is no such limit.
    let plain = direct(&server);
    let _ = plain.list_dir_around(&root, 4 << 20).await.unwrap();
    assert_eq!(server.state().readdir_maxcounts.last(), Some(&(4 << 20)));
    server.assert_clean();
}

#[tokio::test]
async fn a_session_is_opened_and_everything_runs_in_it() {
    for minor in [MinorVersion::V41, MinorVersion::V42] {
        let server = server();
        let client = direct(&server);

        // EXCHANGE_ID by itself says who the server is.
        let params = SessionParams::new("e2e-client", minor);
        let id = client.exchange_id(&params).await.unwrap();
        assert_eq!((id.server_owner.major_id.as_slice(), id.server_scope.as_slice()), (b"mock-server".as_slice(), b"mock-scope".as_slice()));
        assert_eq!(id.impl_id.as_ref().map(|i| i.name.as_str()), Some("mock"));
        assert_eq!(id.flags & EXCHGID4_FLAG_USE_NON_PNFS, EXCHGID4_FLAG_USE_NON_PNFS);
        assert!(!id.is_confirmed());

        let session = client.open_session(&params).await.unwrap();
        assert_eq!(client.minor_version(), minor);
        assert_eq!(session.slot_count(), 8, "the server grants fewer slots than were asked for");
        // The first EXCHANGE_ID's client ID was never confirmed by a
        // session, so the second replaced it (RFC 8881 sec. 18.35.4); once
        // confirmed, asking again returns the same one.
        let confirmed = client.exchange_id(&params).await.unwrap();
        assert!(confirmed.is_confirmed());
        assert_eq!(confirmed.clientid, session.clientid());

        let etc = client.lookup_fh(&["etc"]).await.unwrap();
        let (hostname, info) = client.lookup(&etc, "hostname").await.unwrap();
        assert_eq!(info.size, Some(9));
        assert_eq!(client.read_chunk(&hostname, 0, 64).await.unwrap(), (b"mockhost\n".to_vec(), true));
        assert_eq!(client.list_dir(&etc).await.unwrap(), ["hostname", "motd"]);

        let state = server.state();
        // The handshake ran outside any session, each operation by itself.
        assert_eq!(state.ops_seen()[..5], [vec!["EXCHANGE_ID"], vec!["EXCHANGE_ID"], vec!["CREATE_SESSION"], vec!["SEQUENCE", "RECLAIM_COMPLETE"], vec!["EXCHANGE_ID"]]);
        // Everything since is in the session, in the version asked for.
        assert!(state.log[5..].iter().all(|c| c.minor == minor.as_u32() && c.ops[0] == "OP_SEQUENCE" && c.status == 0));
        assert!(state.log.len() > 8);
        drop(state);
        server.assert_clean();
    }
}

/// Opens and locks under a session owner: no sequence numbers, no
/// confirmation, nothing to release.
#[tokio::test]
async fn state_is_kept_without_owner_sequences() {
    let server = server();
    let client = in_session(&server, MinorVersion::V41).await;
    let before = server.state().log.len();
    let owner = client.state_owner("me").await.unwrap();
    assert_eq!(server.state().log.len(), before, "a session's owner costs no round trip");
    let etc = client.lookup_fh(&["etc"]).await.unwrap();

    let (open, _) = client.open_rw(&owner, &etc, "motd").await.unwrap();
    let (count, _, _) = client.write_via_open(&open, 0, StableHow4::FileSync, b"goodbye\n").await.unwrap();
    assert_eq!(count, 8);
    let mut lock = client.lock(&owner, &open, LockType4::WriteLt, 0, 8).await.unwrap();
    let _stateid = client.lock_more(&open.fh, &mut lock, LockType4::ReadLt, 100, 8).await.unwrap();
    let _stateid = client.unlock(&open.fh, &mut lock, LockType4::WriteLt, 0, 8).await.unwrap();
    let _stateid = client.unlock(&open.fh, &mut lock, LockType4::ReadLt, 100, 8).await.unwrap();
    client.release_lockowner(lock.lock_owner.clone()).await.unwrap();
    client.close_file(&owner, &open).await.unwrap();
    assert_eq!(owner.current_seqid(), 0);

    let seen = ops_since(&server, before).concat();
    assert!(!seen.iter().any(|op| op == "OPEN_CONFIRM" || op == "RELEASE_LOCKOWNER" || op == "SETCLIENTID"), "{seen:?}");
    assert_eq!(server.file(&["etc", "motd"]), b"goodbye\n");
    server.assert_clean();
}

/// Until the client says it has nothing more to reclaim, the server holds
/// it to reclaims only (RFC 8881 sec. 18.51.3).
#[tokio::test]
async fn opens_wait_for_reclaim_complete() {
    let server = server();
    let client = direct(&server);
    let mut params = SessionParams::new("reclaimer", MinorVersion::V41);
    params.reclaim_complete = false;
    let _session = client.open_session(&params).await.unwrap();
    let owner = client.state_owner("me").await.unwrap();
    let etc = client.lookup_fh(&["etc"]).await.unwrap();

    assert!(client.open_read(&owner, &etc, "motd").await.expect_err("not before RECLAIM_COMPLETE").is_grace());
    client.reclaim_complete(false).await.unwrap();
    let (open, _) = client.open_read(&owner, &etc, "motd").await.unwrap();
    client.close_file(&owner, &open).await.unwrap();
    let err = client.reclaim_complete(false).await.expect_err("said already");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::CompleteAlready));
    server.assert_clean();
}

/// Many calls at once on one connection: each takes a slot of its own, and
/// more calls than slots wait their turn.
#[tokio::test]
async fn concurrent_calls_use_the_slots_and_wait_when_there_are_none() {
    let server = server();
    server.state().knobs.slots = 4;
    let mux = muxed(&server, MinorVersion::V41, "concurrent").await;
    let big = mux.client.lookup_fh(&["data", "big"]).await.unwrap();

    let mut tasks = Vec::new();
    for i in 0..64u64 {
        let (client, fh) = (Arc::clone(&mux.client), big.clone());
        tasks.push(tokio::spawn(async move { client.read_chunk(&fh, i * 1000, 1000).await.map(|(data, _)| (i, data)) }));
    }
    for task in tasks {
        let (i, data) = task.await.unwrap().unwrap();
        assert_eq!(data, &super::pattern(200_000)[(i * 1000) as usize..(i * 1000 + 1000) as usize], "read {i}");
    }

    let session = mux.client.session().unwrap();
    assert_eq!((session.slot_count(), session.slots_in_use()), (4, 0));
    let state = server.state();
    let used: Vec<u32> = state.sessions.values().next().unwrap().slots.iter().map(|s| s.seqid).collect();
    assert_eq!(used.len(), 4);
    assert!(used.iter().filter(|seq| **seq > 0).count() > 1, "more than one slot carried requests: {used:?}");
    assert_eq!(used.iter().sum::<u32>() as usize, state.log.len() - 2, "every request after the handshake used a slot exactly once");
    drop(state);
    server.assert_clean();
}

/// A request that never reached the server leaves the client one ahead.
/// The next request is refused as misordered; the client brings the slot
/// back in step with a SEQUENCE alone and then sends the request.
#[tokio::test]
async fn a_lost_request_is_recovered_from() {
    let server = server();
    let client = faulty(&server);
    let _session = client.open_session(&SessionParams::new("faulty", MinorVersion::V41)).await.unwrap();
    let root = client.get_root_fh().await.unwrap();
    let before = server.state().log.len();

    client.transport().then(&[Fault::LoseRequest]);
    assert!(matches!(client.getattr(&root).await, Err(Nfs4Error::Rpc(_))));
    assert_eq!(server.state().log.len(), before, "the server never saw it");

    let info = client.getattr(&root).await.expect("the next request gets through");
    assert!(info.fileid.is_some());
    let seen = ops_since(&server, before);
    assert_eq!(seen, [vec!["SEQUENCE"], vec!["SEQUENCE"], vec!["SEQUENCE", "PUTFH", "GETATTR"]], "refused, resynchronised, then run");
    let statuses: Vec<u32> = server.state().log[before..].iter().map(|c| c.status).collect();
    assert_eq!(statuses, [10063, 0, 0], "NFS4ERR_SEQ_MISORDERED, then success");
    // And the slot stays in step afterwards.
    let _info = client.getattr(&root).await.unwrap();
    server.assert_clean();
}

/// A request that ran but whose reply was lost: the client's guess that it
/// ran is right, and nothing needs recovering. The request itself is not
/// run again by the library.
#[tokio::test]
async fn a_lost_reply_leaves_the_session_in_step() {
    let server = server();
    let client = faulty(&server);
    let _session = client.open_session(&SessionParams::new("faulty", MinorVersion::V41)).await.unwrap();
    let etc = client.lookup_fh(&["etc"]).await.unwrap();
    let before = server.state().log.len();

    client.transport().then(&[Fault::LoseReply]);
    assert!(matches!(client.remove(&etc, "motd").await, Err(Nfs4Error::Rpc(_))));
    assert_eq!(server.resolve(&["etc", "motd"]), None, "the server ran it");

    // The caller does not know that, and asks again: the file is gone.
    assert!(client.remove(&etc, "motd").await.expect_err("already removed").is_not_found());
    assert_eq!(ops_since(&server, before), [vec!["SEQUENCE", "PUTFH", "REMOVE"], vec!["SEQUENCE", "PUTFH", "REMOVE"]], "no resynchronisation was needed");
    server.assert_clean();
}

/// What sessions are for: a transport that retransmits a request whose
/// reply was lost gets the reply the server kept, and the request runs
/// once.
#[tokio::test]
async fn a_retransmitted_request_is_answered_from_the_reply_cache() {
    let server = server();
    let client = faulty(&server);
    let _session = client.open_session(&SessionParams::new("faulty", MinorVersion::V41)).await.unwrap();
    let etc = client.lookup_fh(&["etc"]).await.unwrap();
    let before = server.state().log.len();

    // REMOVE must not run twice, so the client asked for its reply to be
    // kept: the second copy of the request is answered with it.
    client.transport().then(&[Fault::Retransmit]);
    let cinfo = client.remove(&etc, "motd").await.expect("the kept reply, not NFS4ERR_NOENT");
    assert!(cinfo.after > cinfo.before);
    let log = server.state().log[before..].to_vec();
    assert_eq!((log.len(), log[0].replayed, log[1].replayed), (2, false, true));

    // GETATTR may run twice, so no reply was kept. The server says so, and
    // the client runs the request again as a new one.
    let before = server.state().log.len();
    client.transport().then(&[Fault::Retransmit]);
    let info = client.getattr(&etc).await.expect("run again");
    assert!(info.fileid.is_some());
    let statuses: Vec<u32> = server.state().log[before..].iter().map(|c| c.status).collect();
    assert_eq!(statuses, [0, 10068, 0], "run, NFS4ERR_RETRY_UNCACHED_REP for the copy, run again");
    server.assert_clean();
}

/// The server lost the session but still knows the client: a new session,
/// and the opens made under the old one are intact.
#[tokio::test]
async fn a_lost_session_is_replaced_and_state_survives() {
    let server = server();
    let client = in_session(&server, MinorVersion::V41).await;
    let owner = client.state_owner("me").await.unwrap();
    let etc = client.lookup_fh(&["etc"]).await.unwrap();
    let (open, _) = client.open_read(&owner, &etc, "motd").await.unwrap();
    let old = client.session_id().unwrap();

    server.state().drop_sessions();
    let err = client.getattr(&etc).await.expect_err("no such session");
    assert!(err.is_session_lost(), "{err:?}");

    assert_eq!(client.recover_session().await.unwrap(), SessionRecovery::SessionReplaced);
    assert_ne!(client.session_id().unwrap(), old);
    assert_eq!(client.read_via_open(&open, 0, 64).await.unwrap().0, b"welcome\n", "the open outlived the session");
    client.close_file(&owner, &open).await.unwrap();
    server.assert_clean();
}

/// The server restarted: the client is unknown, gets a new client ID, and
/// reclaims what it held before saying it is done.
#[tokio::test]
async fn a_restarted_server_is_recovered_by_reclaiming() {
    let server = server();
    let client = in_session(&server, MinorVersion::V41).await;
    let owner = client.state_owner("me").await.unwrap();
    let etc = client.lookup_fh(&["etc"]).await.unwrap();
    let (open, _) = client.open_rw(&owner, &etc, "motd").await.unwrap();
    let lock = client.lock(&owner, &open, LockType4::WriteLt, 0, 4).await.unwrap();
    let old_client = client.session().unwrap().clientid();

    server.state().restart();
    assert!(client.getattr(&etc).await.expect_err("the session is gone").is_session_lost());
    assert_eq!(client.recover_session().await.unwrap(), SessionRecovery::ClientReplaced);
    assert_ne!(client.session().unwrap().clientid(), old_client);

    // The old stateids mean nothing to the new server instance.
    assert_eq!(client.read_via_open(&open, 0, 1).await.expect_err("stale state").nfs_status(), Some(Nfs4Status::BadStateid));
    let owner = client.state_owner("me").await.unwrap();
    assert!(client.open_read(&owner, &etc, "hostname").await.expect_err("only reclaims for now").is_grace());
    let reopened = client.reclaim_open(&owner, &open).await.unwrap();
    let _relocked = client.reclaim_lock(&owner, &reopened, LockType4::WriteLt, lock.ranges[0].offset, lock.ranges[0].length).await.unwrap();
    client.reclaim_complete(false).await.unwrap();
    server.state().knobs.grace = false;

    assert_eq!(client.read_via_open(&reopened, 0, 64).await.unwrap().0, b"welcome\n");
    let (fresh, _) = client.open_read(&owner, &etc, "hostname").await.unwrap();
    client.close_file(&owner, &fresh).await.unwrap();
    client.close_file(&owner, &reopened).await.unwrap();
    server.assert_clean();
}

#[tokio::test]
async fn a_session_is_closed_and_the_client_id_destroyed() {
    let server = server();
    let client = in_session(&server, MinorVersion::V42).await;
    let clientid = client.session().unwrap().clientid();

    // A client ID with a session cannot be destroyed.
    let err = client.destroy_clientid(clientid, MinorVersion::V42).await.expect_err("still has a session");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::ClientidBusy));

    client.close_session().await.unwrap();
    assert!(server.state().sessions.is_empty());
    assert_eq!(client.minor_version(), MinorVersion::V40);
    client.destroy_clientid(clientid, MinorVersion::V42).await.unwrap();
    assert!(server.state().clients41.is_empty());

    // Back in NFSv4.0, the same client object carries on.
    assert!(!client.get_root_fh().await.unwrap().is_empty());
    assert_eq!(server.state().log.last().unwrap().minor, 0);
    server.assert_clean();
}

#[tokio::test]
async fn stateids_are_tested_and_freed() {
    let server = server();
    let client = in_session(&server, MinorVersion::V41).await;
    let owner = client.state_owner("me").await.unwrap();
    let etc = client.lookup_fh(&["etc"]).await.unwrap();
    let (open, _) = client.open_rw(&owner, &etc, "motd").await.unwrap();
    let mut lock = client.lock(&owner, &open, LockType4::WriteLt, 0, 4).await.unwrap();

    let unknown = Stateid4 { seqid: 1, other: [0x77; 12] };
    let ahead = Stateid4 { seqid: open.stateid.seqid + 5, other: open.stateid.other };
    let statuses = client.test_stateid(vec![open.stateid, lock.lock_stateid, unknown, ahead]).await.unwrap();
    assert_eq!(statuses, [Nfs4Status::Ok, Nfs4Status::Ok, Nfs4Status::BadStateid, Nfs4Status::BadStateid]);

    // A lock stateid with locks under it cannot be freed; an empty one can.
    assert_eq!(client.free_stateid(lock.lock_stateid).await.expect_err("locks held").nfs_status(), Some(Nfs4Status::LocksHeld));
    let _stateid = client.unlock(&open.fh, &mut lock, LockType4::WriteLt, 0, 4).await.unwrap();
    client.free_stateid(lock.lock_stateid).await.unwrap();
    assert_eq!(client.test_stateid(vec![lock.lock_stateid]).await.unwrap(), [Nfs4Status::BadStateid]);
    assert_eq!(server.state().count_states(|k| matches!(k, StateKind::Lock { .. })), 0);
    client.close_file(&owner, &open).await.unwrap();
    server.assert_clean();
}

#[tokio::test]
async fn security_and_channel_operations() {
    let server = server();
    let client = in_session(&server, MinorVersion::V41).await;
    let session = client.session_id().unwrap();

    // The flavors for the root itself, and for a handle's parent.
    let flavors = client.secinfo_no_name(None, SECINFO_STYLE4_CURRENT_FH).await.unwrap();
    assert_eq!(flavors.iter().map(|f| f.flavor).collect::<Vec<_>>(), [1, 6]);
    let etc = client.lookup_fh(&["etc"]).await.unwrap();
    assert_eq!(client.secinfo_no_name(Some(&etc), SECINFO_STYLE4_PARENT).await.unwrap().len(), 2);

    // The session was made without a backchannel; bind this connection as
    // one, then change the program the server calls back on.
    assert_eq!(server.state().sessions[&session].back_conn, None);
    assert_eq!(client.bind_conn_to_session(ChannelDirFromClient4::BackOrBoth).await.unwrap(), ChannelDirFromServer4::Both);
    assert!(server.state().sessions[&session].back_conn.is_some());
    client.backchannel_ctl(CB_PROGRAM + 7, vec![nfs_v4::wire_v41::CallbackSecParms4::AuthNone]).await.unwrap();
    assert_eq!(server.state().sessions[&session].cb_program, CB_PROGRAM + 7);

    // This client never asked for SP4_SSV: it has no SSV to set.
    assert_eq!(client.set_ssv(&[1; 32], b"digest").await.expect_err("no SSV").nfs_status(), Some(Nfs4Status::Inval));
    server.assert_clean();
}

/// The `SEQ4_STATUS_*` bits a server sets reach whoever asks.
#[tokio::test]
async fn sequence_status_flags_are_handed_over() {
    let server = server();
    let client = in_session(&server, MinorVersion::V41).await;
    let owner = client.state_owner("me").await.unwrap();
    assert_eq!(client.renew(&owner).await.unwrap(), 0);

    server.state().knobs.sequence_flags = nfs_v4::wire_v41::SEQ4_STATUS_CB_PATH_DOWN | nfs_v4::wire_v41::SEQ4_STATUS_RECALLABLE_STATE_REVOKED;
    let _root = client.get_root_fh().await.unwrap();
    let flags = client.session().unwrap().take_status_flags();
    assert_eq!(flags, nfs_v4::wire_v41::SEQ4_STATUS_CB_PATH_DOWN | nfs_v4::wire_v41::SEQ4_STATUS_RECALLABLE_STATE_REVOKED);
    assert_eq!(client.renew(&owner).await.unwrap(), 0, "taken once");
    let last = server.state().log.len() - 1;
    assert_eq!(ops_since(&server, last), [vec!["SEQUENCE"]], "renewing a session's lease is a SEQUENCE by itself");
    server.assert_clean();
}

#[tokio::test]
async fn state_protection_is_asked_for_and_granted() {
    let server = server();
    let ops = StateProtectOps4 { must_enforce: nfs_v4::attr::bitmap_of(&[nfs_v4::ops::OP_EXCHANGE_ID, nfs_v4::ops::OP_CREATE_SESSION]), must_allow: nfs_v4::attr::bitmap_of(&[nfs_v4::ops::OP_CLOSE]) };

    let client = direct(&server);
    let mut params = SessionParams::new("machine", MinorVersion::V41);
    params.state_protect = StateProtect4A::MachCred(ops.clone());
    assert_eq!(client.exchange_id(&params).await.unwrap().state_protect, StateProtect4R::MachCred(ops.clone()));

    let mut params = SessionParams::new("ssv", MinorVersion::V41);
    params.state_protect = StateProtect4A::Ssv(SsvSpParms4 { ops: ops.clone(), hash_algs: vec![vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]], encr_algs: vec![vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02]], window: 4, num_gss_handles: 0 });
    let StateProtect4R::Ssv(info) = client.exchange_id(&params).await.unwrap().state_protect else { panic!("expected SSV protection") };
    assert_eq!((info.ops, info.hash_alg, info.encr_alg, info.ssv_len, info.window), (ops, 0, 0, 32, 4));
    assert!(info.handles.is_empty());
    // What the server saw asked for: SP4_MACH_CRED by one owner, SP4_SSV by
    // the other.
    let mut asked: Vec<(Vec<u8>, u32)> = server.state().clients41.values().map(|c| (c.owner.clone(), c.state_protect)).collect();
    asked.sort();
    assert_eq!(asked, [(b"machine".to_vec(), 1), (b"ssv".to_vec(), 2)]);
    server.assert_clean();
}

/// The SSV is changed with SET_SSV, each side proving to the other that it
/// knows the secret: the client over the SEQUENCE it sends, the server over
/// the SEQUENCE result.
#[tokio::test]
async fn the_ssv_is_updated_with_digests_both_ways() {
    // SHA-256 with AES-256 leaves the subkeys whole; SHA-512 with AES-128
    // cuts 64 bytes of HMAC to 16 of key.
    for (hash, cipher) in [(SsvHash::Sha256, SsvCipher::Aes256), (SsvHash::Sha512, SsvCipher::Aes128), (SsvHash::Sha224, SsvCipher::Aes192), (SsvHash::Sha384, SsvCipher::Aes256)] {
        let server = server();
        let client = direct(&server);
        let asked = SsvSpParms4 { ops: StateProtectOps4::default(), hash_algs: vec![hash.oid().to_vec()], encr_algs: vec![cipher.oid().to_vec()], window: 4, num_gss_handles: 0 };
        let mut params = SessionParams::new("ssv-client", MinorVersion::V41);
        params.state_protect = StateProtect4A::Ssv(asked.clone());
        let StateProtect4R::Ssv(granted) = client.exchange_id(&params).await.unwrap().state_protect else { panic!("expected SSV protection") };
        let mut ssv = Ssv::negotiated(&asked, &granted).expect("an algorithm this crate has");
        assert_eq!((ssv.hash(), ssv.cipher(), ssv.len(), ssv.sequence()), (hash, cipher, 32, 0));
        let _session = client.open_session(&params).await.unwrap();
        let clientid = client.session().unwrap().clientid();
        let on_server = |server: &crate::mock::MockServer| server.state().clients41[&clientid].ssv.as_ref().unwrap().value.clone();

        // The server checked the client's digest, and the client the
        // server's; both now hold the new SSV.
        let first: Vec<u8> = (0..32).collect();
        client.update_ssv(&mut ssv, &first).await.unwrap_or_else(|e| panic!("{hash:?}/{cipher:?}: {e}"));
        assert_eq!((ssv.sequence(), on_server(&server)), (1, first.clone()));
        // Again: this digest is made with the SSV the first call set.
        let second = [0xA5; 32];
        client.update_ssv(&mut ssv, &second).await.unwrap();
        assert_eq!(on_server(&server), first.iter().map(|b| b ^ 0xA5).collect::<Vec<_>>());
        assert_eq!(ssv.sequence(), 2);

        // A client that has lost track of the SSV cannot change it.
        let mut stale = Ssv::negotiated(&asked, &granted).unwrap();
        let err = client.update_ssv(&mut stale, &[7; 32]).await.expect_err("the wrong SSV");
        assert_eq!(err.nfs_status(), Some(Nfs4Status::BadSessionDigest));
        assert_eq!(stale.sequence(), 0, "a refused SET_SSV changes nothing here either");
        // Nor can one that sends a digest of its own invention, or a change
        // of the wrong length.
        assert_eq!(client.set_ssv(&[7; 32], &[0; 32]).await.expect_err("a made-up digest").nfs_status(), Some(Nfs4Status::BadSessionDigest));
        assert_eq!(client.update_ssv(&mut ssv, &[7; 8]).await.expect_err("the wrong length").nfs_status(), Some(Nfs4Status::Inval));
        // The real one still works afterwards.
        client.update_ssv(&mut ssv, &[1; 32]).await.unwrap();
        assert_eq!(ssv.sequence(), 3);
        server.assert_clean();
    }
}

/// What the server makes of requests a well-behaved client does not send,
/// passed through as statuses for callers that probe.
#[tokio::test]
async fn the_rules_of_sessions_are_the_servers_to_enforce() {
    let server = server();
    let client = in_session(&server, MinorVersion::V41).await;
    let session = client.session_id().unwrap();
    let status = |res: nfs_v4::CompoundRes| res.nfs_status();

    // A second SEQUENCE, after the one the client put first.
    let again = ArgOp::Sequence { sessionid: session, sequenceid: 1, slotid: 0, highest_slotid: 0, cachethis: false };
    assert_eq!(status(client.compound(vec![again]).await.unwrap()), Nfs4Status::SequencePos);
    // What sessions replaced is gone in NFSv4.1.
    let setclientid = ArgOp::Setclientid { client_verifier: [0; 8], client_id: b"x".to_vec(), cb_program: 0, cb_netid: "tcp".into(), cb_addr: "0.0.0.0.0.0".into(), callback_ident: 0 };
    assert_eq!(status(client.compound(vec![setclientid]).await.unwrap()), Nfs4Status::NotSupp);
    // An NFSv4.2 operation in an NFSv4.1 session.
    let seek = ArgOp::Seek { stateid: Stateid4::ANONYMOUS, offset: 0, what: DataContent4::Data };
    let res = client.compound(vec![ArgOp::Putrootfh, seek]).await.unwrap();
    assert_eq!((res.nfs_status(), res.results[1].op_code), (Nfs4Status::OpIllegal, nfs_v4::ops::OP_ILLEGAL));
    // EXCHANGE_ID without SEQUENCE must be alone.
    let exchange = ArgOp::ExchangeId { client_verifier: [0; 8], client_ownerid: b"x".to_vec(), flags: 0, state_protect: StateProtect4A::None, impl_id: None };
    assert_eq!(status(client.compound_raw(1, vec![exchange, ArgOp::Putrootfh]).await.unwrap()), Nfs4Status::NotOnlyOp);
    // A session that does not exist, and a slot the session does not have.
    let bogus = ArgOp::Sequence { sessionid: [9; 16], sequenceid: 1, slotid: 0, highest_slotid: 0, cachethis: false };
    assert_eq!(status(client.compound_raw(1, vec![bogus]).await.unwrap()), Nfs4Status::BadSession);
    let far = ArgOp::Sequence { sessionid: session, sequenceid: 1, slotid: 500, highest_slotid: 500, cachethis: false };
    assert_eq!(status(client.compound_raw(1, vec![far]).await.unwrap()), Nfs4Status::BadSlot);

    // None of that disturbed the session.
    assert!(!client.get_root_fh().await.unwrap().is_empty());
    server.assert_clean();
}
