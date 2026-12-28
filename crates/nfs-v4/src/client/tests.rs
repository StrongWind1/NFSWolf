//! Unit tests for the client against a scripted transport.
//!
//! These pin down what the client sends and how it accounts for what comes
//! back: sequence numbers in NFSv4.0, slots in a session, which operations
//! each minor version allows. The integration suite runs the same client
//! against a mock server that keeps state.

use std::pin::pin;
use std::task::{Context, Poll, Waker};

use super::testing::{CLIENTID, CONFIRMED, SESSION, Scripted, Step, Xdr, compound_reply, create_session_reply, exchange_id_reply, in_session, sequence_failed, sequence_ok, session_client};
use super::*;
use crate::cb::CbEvent;
use crate::ops::*;
use crate::state::{LockState, OpenState};
use crate::wire::{LockType4, OPEN4_RESULT_CONFIRM, OPEN4_SHARE_ACCESS_READ, OpenClaim4, OpenDelegation4};
use crate::wire_v41::{LayoutIoMode4, LayoutType4};
use crate::wire_v42::{CopyRequirements4, DataContent4};

// Use io::Error as the concrete transport error for classification tests.
type TestError = Nfs4Error<std::io::Error>;

const FH: [u8; 4] = [1, 2, 3, 4];

fn open_state() -> OpenState {
    OpenState { stateid: Stateid4 { seqid: 1, other: [0xCD; 12] }, fh: FH.to_vec(), share_access: 3, share_deny: 0, rflags: 0, cinfo: ChangeInfo4::default(), attrset: Vec::new(), delegation: OpenDelegation4::None, confirmed: true }
}

/// The body of a successful OPEN with these result flags and no delegation.
fn open_ok(rflags: u32) -> Vec<u8> {
    Xdr::new()
        .stateid(1)
        .fixed(&[0; 20]) // change_info4
        .u32(rflags)
        .u32(0) // empty attrset
        .u32(0) // OPEN_DELEGATE_NONE
        .done()
}

/// PUTFH + OPEN + GETFH + GETATTR, as `open` sends.
fn open_ops(rflags: u32) -> Vec<(u32, u32, Vec<u8>)> {
    vec![(OP_PUTFH, 0, vec![]), (OP_OPEN, 0, open_ok(rflags)), (OP_GETFH, 0, Xdr::new().opaque(&FH).done()), (OP_GETATTR, 0, vec![0; 8])]
}

fn borrowed(ops: &[(u32, u32, Vec<u8>)]) -> Vec<(u32, u32, &[u8])> {
    ops.iter().map(|(op, st, body)| (*op, *st, body.as_slice())).collect()
}

fn open_reply(rflags: u32) -> Vec<u8> {
    compound_reply(&borrowed(&open_ops(rflags)))
}

fn write_reply(count: u32) -> Vec<u8> {
    let body = Xdr::new().u32(count).u32(2).fixed(&[0; 8]).done();
    compound_reply(&[(OP_PUTFH, 0, &[]), (OP_WRITE, 0, &body)])
}

fn close_reply() -> Vec<u8> {
    compound_reply(&[(OP_PUTFH, 0, &[]), (OP_CLOSE, 0, &Xdr::new().stateid(2).done())])
}

/// A `LOCK4denied`: who holds the conflicting lock.
fn denied_body() -> Vec<u8> {
    Xdr::new().u64(100).u64(50).u32(2).u64(0xFEED).opaque(b"other-owner").done()
}

// ---------------------------------------------------------------------------
// NFSv4.0: plain COMPOUNDs and state-owner sequences
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_new_client_speaks_v40_and_sends_operations_as_given() {
    let client = Scripted::replies(vec![compound_reply(&[(OP_PUTROOTFH, 0, &[]), (OP_GETFH, 0, &Xdr::new().opaque(&FH).done())])]);
    assert_eq!(client.minor_version(), MinorVersion::V40);
    assert!(client.session().is_none() && client.session_id().is_none());
    assert_eq!(client.get_root_fh().await.unwrap(), FH);
    let sent = client.transport().sent();
    assert_eq!((sent[0].minorversion(), sent[0].op_count(), sent[0].first_op()), (0, 2, OP_PUTROOTFH));
}

/// PUTFH of a stale directory stops the COMPOUND, OPEN never runs, and the
/// client must not consume a seqid for it.
#[tokio::test]
async fn open_with_stale_directory_does_not_advance_seqid() {
    let owner = Nfs4Session::new(7, [0; 8], b"test");
    let client = Scripted::replies(vec![compound_reply(&[(OP_PUTFH, 70, &[])])]);
    let err = client.open_read(&owner, &[9], "f").await.expect_err("stale directory");
    assert!(err.is_stale());
    assert_eq!(owner.current_seqid(), 1);
}

/// An OPEN that ran and was refused does advance the sequence.
#[tokio::test]
async fn refused_open_advances_seqid() {
    let owner = Nfs4Session::new(7, [0; 8], b"test");
    let client = Scripted::replies(vec![compound_reply(&[(OP_PUTFH, 0, &[]), (OP_OPEN, 13, &[])])]);
    let err = client.open_read(&owner, &[9], "f").await.expect_err("access denied");
    assert!(err.is_permission_denied());
    assert_eq!(owner.current_seqid(), 2);
}

/// RFC 7530 sec. 16.18: a server that does not know the open-owner asks for
/// the open to be confirmed, and the confirmation spends a seqid of its own.
#[tokio::test]
async fn open_confirm_follows_when_the_server_asks() {
    let owner = Nfs4Session::new(7, [0; 8], b"test");
    let confirm = compound_reply(&[(OP_PUTFH, 0, &[]), (OP_OPEN_CONFIRM, 0, &Xdr::new().stateid(2).done())]);
    let client = Scripted::replies(vec![open_reply(OPEN4_RESULT_CONFIRM), confirm]);
    let (state, _info) = client.open_read(&owner, &FH, "f").await.unwrap();
    assert_eq!(state.stateid.seqid, 2, "the confirmed stateid replaces the one OPEN returned");
    assert!(state.confirmed);
    assert_eq!(owner.current_seqid(), 3, "OPEN and OPEN_CONFIRM each spend one");
    let sent = client.transport().sent();
    // PUTFH of a four-byte handle is twelve bytes, so OPEN starts at 24.
    assert_eq!((sent[0].word(24), sent[0].word(28)), (OP_OPEN, 1), "OPEN carries the owner's seqid");
    assert_eq!(sent[1].word(24), OP_OPEN_CONFIRM);
}

/// LOCK spends one open-owner seqid and starts the lock-owner's own
/// sequence; LOCKU continues the lock-owner's sequence, not the
/// open-owner's.
#[tokio::test]
async fn lock_and_unlock_keep_separate_sequences() {
    let owner = Nfs4Session::new(7, [0; 8], b"test");
    let lock_sid = Xdr::new().stateid(1).done();
    let unlock_sid = Xdr::new().stateid(2).done();
    let client = Scripted::replies(vec![compound_reply(&[(OP_PUTFH, 0, &[]), (OP_LOCK, 0, &lock_sid)]), compound_reply(&[(OP_PUTFH, 0, &[]), (OP_LOCKU, 10026, &[])]), compound_reply(&[(OP_PUTFH, 0, &[]), (OP_LOCKU, 0, &unlock_sid)])]);

    let mut lock = client.lock(&owner, &open_state(), LockType4::WriteLt, 0, 10).await.expect("lock");
    assert_eq!(owner.current_seqid(), 2, "LOCK continues the open-owner sequence exactly once");
    assert_eq!(lock.seqid, LockState::INITIAL_SEQID + 1, "the new lock-owner's first seqid is spent");
    assert!(lock.lock_owner.owner.starts_with(b"test-lock-"), "the lock-owner is named after the open-owner");

    let err = client.unlock(&FH, &mut lock, LockType4::WriteLt, 0, 10).await.expect_err("bad seqid");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::BadSeqid));
    assert_eq!(lock.seqid, LockState::INITIAL_SEQID + 1, "NFS4ERR_BAD_SEQID leaves the sequence where it was");

    let sid = client.unlock(&FH, &mut lock, LockType4::WriteLt, 0, 10).await.expect("unlock");
    assert_eq!(sid.seqid, 2);
    assert_eq!(lock.lock_stateid.seqid, 2);
    assert_eq!(lock.seqid, LockState::INITIAL_SEQID + 2);
    assert_eq!(lock.ranges, []);
    assert_eq!(owner.current_seqid(), 2, "LOCKU does not touch the open-owner sequence");
}

/// A second range under the same lock-owner continues its sequence and
/// leaves the open-owner's alone.
#[tokio::test]
async fn lock_more_uses_the_existing_lock_owner() {
    let owner = Nfs4Session::new(7, [0; 8], b"test");
    let client = Scripted::replies(vec![compound_reply(&[(OP_PUTFH, 0, &[]), (OP_LOCK, 0, &Xdr::new().stateid(1).done())]), compound_reply(&[(OP_PUTFH, 0, &[]), (OP_LOCK, 0, &Xdr::new().stateid(2).done())])]);
    let mut lock = client.lock(&owner, &open_state(), LockType4::ReadLt, 0, 10).await.unwrap();
    let sid = client.lock_more(&FH, &mut lock, LockType4::ReadLt, 20, 10).await.unwrap();
    assert_eq!((sid.seqid, lock.lock_stateid.seqid, lock.ranges.len()), (2, 2, 2));
    assert_eq!(lock.seqid, LockState::INITIAL_SEQID + 2);
    assert_eq!(owner.current_seqid(), 2);
}

/// A refused lock says who is in the way, and still spends the seqid.
#[tokio::test]
async fn a_denied_lock_carries_the_conflicting_lock() {
    let owner = Nfs4Session::new(7, [0; 8], b"test");
    let denied = denied_body();
    let client = Scripted::replies(vec![compound_reply(&[(OP_PUTFH, 0, &[]), (OP_LOCK, 10010, &denied)]), compound_reply(&[(OP_PUTFH, 0, &[]), (OP_LOCKT, 10010, &denied)]), compound_reply(&[(OP_PUTFH, 0, &[]), (OP_LOCKT, 0, &[])])]);

    let err = client.lock(&owner, &open_state(), LockType4::WriteLt, 120, 10).await.expect_err("denied");
    let Nfs4Error::Denied(held) = &err else { panic!("expected the conflicting lock, got {err:?}") };
    assert_eq!((held.offset, held.length, held.locktype, held.owner.clientid), (100, 50, LockType4::WriteLt, 0xFEED));
    assert_eq!(held.owner.owner, b"other-owner");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::Denied));
    assert_eq!(owner.current_seqid(), 2, "NFS4ERR_DENIED is an ordinary error: the seqid is spent");

    let held = client.test_lock(&FH, &owner.lock_owner("asker"), LockType4::WriteLt, 120, 10).await.unwrap().expect("a holder");
    assert_eq!(held.offset, 100);
    assert_eq!(client.test_lock(&FH, &owner.lock_owner("asker"), LockType4::WriteLt, 500, 10).await.unwrap(), None);
    assert_eq!(owner.current_seqid(), 2, "LOCKT is not sequenced");
}

/// A short write is legal: the rest is resent from where the server
/// stopped, and the transfer only ends when every byte was accepted.
#[tokio::test]
async fn write_file_resends_after_a_short_write() {
    let owner = Nfs4Session::new(7, [0; 8], b"test");
    let getattr = compound_reply(&[(OP_PUTFH, 0, &[]), (OP_GETATTR, 0, &[0u8; 8])]);
    let client = Scripted::replies(vec![open_reply(0), write_reply(4), write_reply(6), getattr, close_reply()]);
    let _info = client.write_file(&owner, &[9], "f", &[7; 10]).await.expect("write");
    assert_eq!(client.transport().remaining(), 0, "every scripted reply, CLOSE included, must be used");
    assert_eq!(owner.current_seqid(), 3, "OPEN and CLOSE each spend one seqid");
}

/// A WRITE that accepts nothing fails the transfer, and the file is still
/// closed rather than left open until the lease expires.
#[tokio::test]
async fn write_file_stops_on_zero_progress_and_still_closes() {
    let owner = Nfs4Session::new(7, [0; 8], b"test");
    let client = Scripted::replies(vec![open_reply(0), write_reply(0), close_reply()]);
    let err = client.write_file(&owner, &[9], "f", &[7; 10]).await.expect_err("stalled write");
    assert!(matches!(err, Nfs4Error::WriteStalled { offset: 0 }), "got {err:?}");
    assert_eq!(client.transport().remaining(), 0, "CLOSE must be sent after a failed write");
}

#[tokio::test]
async fn establish_names_the_open_owner_after_the_client() {
    let setclientid = Xdr::new().u64(0xC1).fixed(&[9; 8]).done();
    let client = Scripted::replies(vec![compound_reply(&[(OP_SETCLIENTID, 0, &setclientid)]), compound_reply(&[(OP_SETCLIENTID_CONFIRM, 0, &[])])]);
    let owner = client.establish("my-client", "0.0.0.0.0.0").await.unwrap();
    assert!(owner.is_confirmed() && !owner.is_sessioned());
    assert_eq!((owner.clientid(), owner.confirm_verifier(), owner.current_seqid()), (0xC1, [9; 8], 1));
    assert_eq!(owner.open_owner().owner, b"my-client");
    let sent = client.transport().sent();
    assert_eq!((sent[0].first_op(), sent[1].first_op()), (OP_SETCLIENTID, OP_SETCLIENTID_CONFIRM));
}

#[test]
fn verifiers_differ_between_calls() {
    assert_ne!(fresh_verifier(), fresh_verifier(), "each client must be a new incarnation");
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

#[tokio::test]
async fn open_session_runs_the_handshake_and_switches_the_client() {
    let client = session_client(MinorVersion::V42, vec![]).await;
    assert_eq!(client.minor_version(), MinorVersion::V42);
    assert_eq!(client.session_id(), Some(SESSION));
    let session = client.session().unwrap();
    assert_eq!((session.clientid(), session.slot_count(), session.slot_seqid(0)), (CLIENTID, 4, Some(2)));

    let sent = client.transport().sent();
    assert_eq!(sent.len(), 3);
    // EXCHANGE_ID and CREATE_SESSION run outside any session.
    assert_eq!((sent[0].minorversion(), sent[0].op_count(), sent[0].first_op()), (2, 1, OP_EXCHANGE_ID));
    assert_eq!((sent[1].minorversion(), sent[1].op_count(), sent[1].first_op()), (2, 1, OP_CREATE_SESSION));
    // CREATE_SESSION carries the client ID and the sequence EXCHANGE_ID gave.
    assert_eq!(((u64::from(sent[1].word(16)) << 32) | u64::from(sent[1].word(20)), sent[1].word(24)), (CLIENTID, 1));
    // RECLAIM_COMPLETE is the session's first request: sequence 1, slot 0,
    // cached because repeating it would fail with NFS4ERR_COMPLETE_ALREADY.
    assert_eq!(sent[2].sequence(), Some((1, 0, 0, true)));
    assert_eq!((sent[2].op_count(), sent[2].op_after_sequence()), (2, OP_RECLAIM_COMPLETE));
}

/// A client that already told this server it had nothing to reclaim is told
/// so; that is not a failure to open the session.
#[tokio::test]
async fn open_session_accepts_complete_already() {
    let client = Scripted::replies(vec![exchange_id_reply(CLIENTID, 1, 0), create_session_reply(1), in_session(1, &[(OP_RECLAIM_COMPLETE, 10054, &[])])]);
    let _session = client.open_session(&SessionParams::new("c", MinorVersion::V41)).await.unwrap();
    assert_eq!(client.minor_version(), MinorVersion::V41);
}

/// If the handshake fails at its last step, the client is as it was.
#[tokio::test]
async fn a_failed_handshake_leaves_the_client_unchanged() {
    let client = Scripted::replies(vec![exchange_id_reply(CLIENTID, 1, 0), create_session_reply(1), in_session(1, &[(OP_RECLAIM_COMPLETE, 10008, &[])])]);
    let err = client.open_session(&SessionParams::new("c", MinorVersion::V41)).await.expect_err("NFS4ERR_DELAY");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::Delay));
    assert_eq!(client.minor_version(), MinorVersion::V40);
    assert!(client.session().is_none());

    // A data-server client reclaims nothing and sends no RECLAIM_COMPLETE.
    let ds = Scripted::replies(vec![exchange_id_reply(CLIENTID, 1, 0), create_session_reply(1)]);
    let _session = ds.open_session(&SessionParams::new("c", MinorVersion::V41).for_data_server()).await.unwrap();
    assert_eq!(ds.transport().sent().len(), 2);
    assert!(matches!(ds.open_session(&SessionParams::new("c", MinorVersion::V40)).await, Err(Nfs4Error::WrongMinorVersion { .. })));
}

/// In a session every COMPOUND starts with SEQUENCE, and the caller never
/// sees it: results line up with the operations it asked for.
#[tokio::test]
async fn in_a_session_sequence_is_added_and_its_result_removed() {
    let fh = Xdr::new().opaque(&FH).done();
    let client = session_client(MinorVersion::V41, vec![Step::Reply(in_session(2, &[(OP_PUTROOTFH, 0, &[]), (OP_GETFH, 0, &fh)]))]).await;
    let res = client.compound(vec![ArgOp::Putrootfh, ArgOp::Getfh]).await.unwrap();
    assert_eq!(res.results.iter().map(|op| op.op_code).collect::<Vec<_>>(), [OP_PUTROOTFH, OP_GETFH]);
    assert!(matches!(&res.results[1].data, ResOpData::Fh(got) if got == &FH));

    let request = &client.transport().sent()[3];
    assert_eq!((request.minorversion(), request.op_count()), (1, 3));
    assert_eq!(request.sequence(), Some((2, 0, 0, false)));
    assert_eq!(request.op_after_sequence(), OP_PUTROOTFH);
    assert_eq!(client.session().unwrap().slot_seqid(0), Some(3));
}

/// A reply the server keeps is what makes a lost reply to a
/// non-idempotent request recoverable; a read needs no such thing.
#[tokio::test]
async fn cachethis_is_asked_only_for_what_must_not_run_twice() {
    let cinfo = [0u8; 20];
    let client = session_client(MinorVersion::V41, vec![Step::Reply(in_session(2, &[(OP_PUTFH, 0, &[]), (OP_REMOVE, 0, &cinfo)])), Step::Reply(in_session(3, &[(OP_PUTFH, 0, &[]), (OP_GETATTR, 0, &[0; 8])]))]).await;
    let _cinfo = client.remove(&FH, "victim").await.unwrap();
    let _info = client.getattr(&FH).await.unwrap();
    let sent = client.transport().sent();
    assert_eq!(sent[3].sequence(), Some((2, 0, 0, true)), "REMOVE");
    assert_eq!(sent[4].sequence(), Some((3, 0, 0, false)), "GETATTR");
}

/// When SEQUENCE fails nothing ran: the caller sees that status with no
/// results, and the slot is unchanged.
#[tokio::test]
async fn a_failed_sequence_is_the_compound_status() {
    let client = session_client(MinorVersion::V41, vec![Step::Reply(sequence_failed(10052))]).await;
    let err = client.getattr(&FH).await.expect_err("NFS4ERR_BADSESSION");
    assert!(err.is_session_lost(), "got {err:?}");
    let session = client.session().unwrap();
    assert_eq!((session.slot_seqid(0), session.slots_in_use()), (Some(2), 0));
}

/// A request that got no reply is assumed to have run. When it had not, the
/// server refuses the next one on that slot as misordered. The client brings
/// the slot back in step with a SEQUENCE alone, then sends the request.
#[tokio::test]
async fn a_slot_that_got_ahead_is_resynchronised_before_the_request_is_resent() {
    let probe_ok = compound_reply(&[(OP_SEQUENCE, 0, &sequence_ok(2, 0, 3, 0))]);
    let ok = in_session(3, &[(OP_PUTFH, 0, &[]), (OP_GETATTR, 0, &[0; 8])]);
    let client = session_client(MinorVersion::V41, vec![Step::Fail, Step::Reply(sequence_failed(10063)), Step::Reply(probe_ok), Step::Reply(ok)]).await;

    assert!(matches!(client.getattr(&FH).await, Err(Nfs4Error::Rpc(_))));
    let session = client.session().unwrap();
    assert_eq!((session.slot_seqid(0), session.slots_in_use()), (Some(3), 0), "the lost request is assumed to have run");

    let _info = client.getattr(&FH).await.expect("the request succeeds once the slot is in step");
    let sent = &client.transport().sent()[3..];
    let sequences: Vec<(u32, u32)> = sent.iter().map(|r| (r.sequence().unwrap().0, r.op_count())).collect();
    // (sequence ID, operations): lost; refused as misordered; SEQUENCE alone
    // one back; the request after it.
    assert_eq!(sequences, [(2, 3), (3, 3), (2, 1), (3, 3)]);
    assert_eq!((session.slot_seqid(0), session.slots_in_use()), (Some(4), 0));
}

/// A request the server takes for a retransmission, with no reply kept, is
/// run again as a new request -- when nothing in it minds running twice.
#[tokio::test]
async fn an_uncached_retry_is_run_again_only_when_that_is_safe() {
    let uncached = |seq: u32| in_session(seq, &[(OP_PUTFH, 10068, &[])]);
    let ok = in_session(3, &[(OP_PUTFH, 0, &[]), (OP_GETATTR, 0, &[0; 8])]);
    let client = session_client(MinorVersion::V41, vec![Step::Reply(uncached(2)), Step::Reply(ok), Step::Reply(uncached(4))]).await;

    let _info = client.getattr(&FH).await.expect("GETATTR is safe to run again");
    let sequences: Vec<u32> = client.transport().sent()[3..].iter().map(|r| r.sequence().unwrap().0).collect();
    assert_eq!(sequences, [2, 3]);

    // REMOVE asked for its reply to be kept; a server that says it was not
    // is not to be trusted with a second REMOVE.
    let err = client.remove(&FH, "victim").await.expect_err("not run again");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::RetryUncachedRep));
    assert_eq!(client.transport().sent().len(), 6);
}

/// A call abandoned while its request is out gives its slot back, as one
/// whose request may have run.
#[tokio::test]
async fn a_dropped_call_gives_its_slot_back() {
    let client = session_client(MinorVersion::V41, vec![Step::Hang]).await;
    let session = client.session().unwrap();
    {
        let mut call = pin!(client.getattr(&FH));
        assert!(matches!(call.as_mut().poll(&mut Context::from_waker(Waker::noop())), Poll::Pending));
        assert_eq!(session.slots_in_use(), 1);
    }
    assert_eq!((session.slots_in_use(), session.slot_seqid(0)), (0, Some(3)));
}

/// Two calls in flight at once are on different slots.
#[tokio::test]
async fn concurrent_calls_take_separate_slots() {
    let client = session_client(MinorVersion::V41, vec![Step::Hang, Step::Hang]).await;
    let mut first = pin!(client.getattr(&FH));
    let mut second = pin!(client.getattr(&FH));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(first.as_mut().poll(&mut cx).is_pending() && second.as_mut().poll(&mut cx).is_pending());
    let sent = client.transport().sent();
    // (sequence, slot, highest slot in use, cachethis)
    assert_eq!(sent[3].sequence(), Some((2, 0, 0, false)));
    assert_eq!(sent[4].sequence(), Some((1, 1, 1, false)));
}

#[tokio::test]
async fn renew_is_a_bare_sequence_in_a_session_and_renew_in_v40() {
    let flags = 0x100;
    let client = session_client(MinorVersion::V41, vec![Step::Reply(compound_reply(&[(OP_SEQUENCE, 0, &sequence_ok(2, 0, 3, flags))]))]).await;
    let owner = client.state_owner("me").await.unwrap();
    assert_eq!(client.renew(&owner).await.unwrap(), flags, "the server's status flags are handed over");
    let request = &client.transport().sent()[3];
    assert_eq!((request.op_count(), request.first_op()), (1, OP_SEQUENCE));

    let v40 = Scripted::replies(vec![compound_reply(&[(OP_RENEW, 0, &[])])]);
    assert_eq!(v40.renew(&Nfs4Session::new(0xAB, [0; 8], b"o")).await.unwrap(), 0);
    let request = &v40.transport().sent()[0];
    assert_eq!((request.first_op(), request.word(16), request.word(20)), (OP_RENEW, 0, 0xAB));
}

/// In a session the owner's seqid is zero in every operation that has one
/// (RFC 8881 sec. 8.13), no `OPEN_CONFIRM` is sent whatever the server
/// says, and `RELEASE_LOCKOWNER` is not sent at all.
#[tokio::test]
async fn a_session_owner_sends_no_sequence_numbers() {
    let lock = Xdr::new().stateid(1).done();
    let client = session_client(
        MinorVersion::V41,
        vec![
            Step::Reply(in_session(2, &borrowed(&open_ops(OPEN4_RESULT_CONFIRM)))),
            Step::Reply(in_session(3, &[(OP_PUTFH, 0, &[]), (OP_LOCK, 0, &lock)])),
            Step::Reply(in_session(4, &[(OP_PUTFH, 0, &[]), (OP_LOCKU, 0, &lock)])),
            Step::Reply(in_session(5, &[(OP_PUTFH, 0, &[]), (OP_CLOSE, 0, &lock)])),
        ],
    )
    .await;
    let owner = client.state_owner("me").await.unwrap();
    assert!(owner.is_sessioned());
    assert_eq!((owner.clientid(), owner.current_seqid()), (CLIENTID, 0));
    assert_eq!(client.transport().sent().len(), 3, "a session owner needs no round trip");

    let (state, _info) = client.open_read(&owner, &FH, "f").await.unwrap();
    let mut held = client.lock(&owner, &state, LockType4::WriteLt, 0, 1).await.unwrap();
    assert_eq!(held.seqid, 0);
    let _sid = client.unlock(&FH, &mut held, LockType4::WriteLt, 0, 1).await.unwrap();
    assert_eq!(held.seqid, 0);
    client.release_lockowner(held.lock_owner.clone()).await.unwrap();
    client.close_file(&owner, &state).await.unwrap();
    assert_eq!(owner.current_seqid(), 0);

    let sent = client.transport().sent();
    assert_eq!(sent.len(), 7, "OPEN, LOCK, LOCKU, CLOSE: no OPEN_CONFIRM, no RELEASE_LOCKOWNER");
    // After SEQUENCE (36 bytes from 12) and PUTFH of a four-byte handle
    // (12 bytes), the operation starts at 60 and its first argument at 64.
    assert_eq!((sent[3].word(60), sent[3].word(64)), (OP_OPEN, 0), "OPEN seqid");
    assert_eq!((sent[6].word(60), sent[6].word(64)), (OP_CLOSE, 0), "CLOSE seqid");
}

#[tokio::test]
async fn recover_session_tells_a_lost_session_from_a_restarted_server() {
    // Session lost while client ID still exists: CREATE_SESSION succeeds directly
    // using the tracked clientid_sequence (2 after the initial CREATE_SESSION at 1).
    let client = session_client(MinorVersion::V41, vec![Step::Reply(create_session_reply(2))]).await;
    assert_eq!(client.recover_session().await.unwrap(), SessionRecovery::SessionReplaced);
    let sent = client.transport().sent();
    assert_eq!((sent[3].first_op(), sent[3].word(24)), (OP_CREATE_SESSION, 2), "the new session uses the tracked clientid_sequence");
    assert_eq!(client.session().unwrap().slot_seqid(0), Some(1), "a new session starts its slots over");

    // If tracked clientid_sequence is out of step, SEQ_MISORDERED falls back
    // to EXCHANGE_ID + CREATE_SESSION and still reports SessionReplaced when
    // the server confirms the same client ID.
    let misordered = compound_reply(&[(OP_CREATE_SESSION, Nfs4Status::SeqMisordered.as_u32(), &[])]);
    client.transport().then(vec![Step::Reply(misordered), Step::Reply(exchange_id_reply(CLIENTID, 5, CONFIRMED)), Step::Reply(create_session_reply(5))]);
    assert_eq!(client.recover_session().await.unwrap(), SessionRecovery::SessionReplaced);
    assert_eq!(client.transport().sent().last().unwrap().word(24), 5);

    // The server restarted and forgot the client: CREATE_SESSION gets
    // STALE_CLIENTID, then EXCHANGE_ID + CREATE_SESSION establishes a new client ID.
    let stale_cid = compound_reply(&[(OP_CREATE_SESSION, Nfs4Status::StaleClientid.as_u32(), &[])]);
    client.transport().then(vec![Step::Reply(stale_cid), Step::Reply(exchange_id_reply(0x999, 1, 0)), Step::Reply(create_session_reply(1))]);
    assert_eq!(client.recover_session().await.unwrap(), SessionRecovery::ClientReplaced);
    assert_eq!(client.session().unwrap().clientid(), 0x999);
    assert_eq!(client.transport().sent().len(), 10, "no RECLAIM_COMPLETE: the caller reclaims first");

    let v40 = Scripted::replies(vec![]);
    assert!(matches!(v40.recover_session().await, Err(Nfs4Error::WrongMinorVersion { .. })));
}

#[tokio::test]
async fn close_session_destroys_it_and_returns_to_v40() {
    let client = session_client(MinorVersion::V42, vec![Step::Reply(compound_reply(&[(OP_DESTROY_SESSION, 0, &[])]))]).await;
    client.close_session().await.unwrap();
    assert_eq!(client.minor_version(), MinorVersion::V40);
    assert!(client.session().is_none());
    let request = &client.transport().sent()[3];
    assert_eq!((request.minorversion(), request.op_count(), request.first_op()), (2, 1, OP_DESTROY_SESSION), "alone in its COMPOUND, without SEQUENCE");
    // Closing again has nothing to do.
    client.close_session().await.unwrap();
    assert_eq!(client.transport().sent().len(), 4);
}

/// A client over a second transport is the same NFSv4 client: one session,
/// one slot table, whichever connection or credential a request goes by.
#[tokio::test]
async fn clients_sharing_a_session_share_its_slots() {
    let first = session_client(MinorVersion::V41, vec![Step::Reply(in_session(3, &[(OP_PUTFH, 0, &[]), (OP_GETATTR, 0, &[0; 8])]))]).await;
    let other = Scripted::replies(vec![in_session(2, &[(OP_PUTFH, 0, &[]), (OP_GETATTR, 0, &[0; 8])]), compound_reply(&[(OP_DESTROY_SESSION, 0, &[])])]).into_transport();
    let second = first.with_transport(other);
    assert_eq!((second.minor_version(), second.session_id()), (MinorVersion::V41, Some(SESSION)));

    // The second client's request takes the next sequence ID of the shared
    // slot, and the first client's request the one after.
    let _info = second.getattr(&FH).await.unwrap();
    let _info = first.getattr(&FH).await.unwrap();
    assert_eq!(second.transport().sent()[0].sequence(), Some((2, 0, 0, false)));
    assert_eq!(first.transport().sent()[3].sequence(), Some((3, 0, 0, false)));

    // Closing the session through one closes it for both.
    second.close_session().await.unwrap();
    assert_eq!((first.minor_version(), first.session_id()), (MinorVersion::V40, None));
}

// ---------------------------------------------------------------------------
// Minor-version gating
// ---------------------------------------------------------------------------

/// An operation the minor version does not have is refused here, before
/// anything is sent.
#[tokio::test]
async fn operations_of_another_minor_version_are_refused_locally() {
    let wrong = |r: Result<(), TestError>, needs, speaking| assert!(matches!(r, Err(Nfs4Error::WrongMinorVersion { needs: n, speaking: s }) if n == needs && s == speaking), "{needs} from {speaking}");
    let owner = Nfs4Session::new(1, [0; 8], b"o");

    let v40 = Scripted::replies(vec![]);
    wrong(v40.test_stateid(vec![]).await.map(drop), MinorVersion::V41, MinorVersion::V40);
    wrong(v40.reclaim_complete(false).await, MinorVersion::V41, MinorVersion::V40);
    wrong(v40.getxattr(&FH, "a").await.map(drop), MinorVersion::V42, MinorVersion::V40);
    wrong(v40.open(&owner, &FH, OpenRequest::by_filehandle(OPEN4_SHARE_ACCESS_READ)).await.map(drop), MinorVersion::V41, MinorVersion::V40);
    wrong(v40.open(&owner, &FH, OpenRequest::read("f").want(0x100)).await.map(drop), MinorVersion::V41, MinorVersion::V40);
    wrong(v40.open(&owner, &FH, OpenRequest::read("f").claim(OpenClaim4::DelegPrevFh)).await.map(drop), MinorVersion::V41, MinorVersion::V40);
    assert!(v40.transport().sent().is_empty());

    let v41 = session_client(MinorVersion::V41, vec![]).await;
    wrong(v41.getxattr(&FH, "a").await.map(drop), MinorVersion::V42, MinorVersion::V41);
    wrong(v41.seek(&FH, Stateid4::ANONYMOUS, 0, DataContent4::Data).await.map(drop), MinorVersion::V42, MinorVersion::V41);
    wrong(v41.copy(CopyRequest::whole_file(&FH, Stateid4::ANONYMOUS, &FH, Stateid4::ANONYMOUS)).await.map(drop), MinorVersion::V42, MinorVersion::V41);
    // Sessions replaced SETCLIENTID.
    wrong(v41.establish("c", "0.0.0.0.0.0").await.map(drop), MinorVersion::V40, MinorVersion::V41);
    assert_eq!(v41.transport().sent().len(), 3, "only the handshake was sent");
}

// ---------------------------------------------------------------------------
// NFSv4.1 helpers
// ---------------------------------------------------------------------------

/// A device address that does not fit is asked for once more, with the
/// size the server named.
#[tokio::test]
async fn getdeviceinfo_asks_again_with_the_size_the_server_wants() {
    let addr = Xdr::new().u32(1).opaque(&[0xDA; 8]).u32(0).done();
    let too_small = Xdr::new().u32(9000).done();
    let client = session_client(MinorVersion::V41, vec![Step::Reply(in_session(2, &[(OP_GETDEVICEINFO, 10005, &too_small)])), Step::Reply(in_session(3, &[(OP_GETDEVICEINFO, 0, &addr)]))]).await;
    let (device, notification) = client.getdeviceinfo([7; 16], LayoutType4::NfsV41Files, 512, &[]).await.unwrap();
    assert_eq!((device.layout_type, device.body.as_slice()), (LayoutType4::NfsV41Files, [0xDA; 8].as_slice()));
    assert_eq!(notification, [0u32; 0]);
    let sent = client.transport().sent();
    // GETDEVICEINFO4args: device ID (16), layout type (4), then maxcount.
    assert_eq!((sent[3].arg_after_sequence(20), sent[4].arg_after_sequence(20)), (512, 9000));
}

/// The server names the size once. A server that keeps saying "too small",
/// or asks for more than a device address could need, gets the error back.
#[tokio::test]
async fn getdeviceinfo_does_not_chase_a_server_that_keeps_asking() {
    let more = |n: u32| Xdr::new().u32(n).done();
    let client = session_client(MinorVersion::V41, vec![Step::Reply(in_session(2, &[(OP_GETDEVICEINFO, 10005, &more(9000))])), Step::Reply(in_session(3, &[(OP_GETDEVICEINFO, 10005, &more(90_000))])), Step::Reply(in_session(4, &[(OP_GETDEVICEINFO, 10005, &more(u32::MAX))]))]).await;
    let err = client.getdeviceinfo([7; 16], LayoutType4::NfsV41Files, 512, &[]).await.expect_err("still too small");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::TooSmall));
    assert_eq!(client.transport().sent().len(), 5, "asked twice, not three times");
    let err = client.getdeviceinfo([7; 16], LayoutType4::NfsV41Files, 512, &[]).await.expect_err("absurd size");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::TooSmall));
    assert_eq!(client.transport().sent().len(), 6, "a size past the cap is not asked for");
}

#[tokio::test]
async fn test_stateid_names_each_status() {
    let body = Xdr::new().u32(3).u32(0).u32(10025).u32(10087).done();
    let client = session_client(MinorVersion::V41, vec![Step::Reply(in_session(2, &[(OP_TEST_STATEID, 0, &body)]))]).await;
    let statuses = client.test_stateid(vec![Stateid4::ANONYMOUS; 3]).await.unwrap();
    assert_eq!(statuses, [Nfs4Status::Ok, Nfs4Status::BadStateid, Nfs4Status::DelegRevoked]);
}

/// A recall is answered with the return it asks for; a slot recall lowers the
/// slot table limit and sends a lone SEQUENCE per RFC 8881 sec. 20.8.3.
#[tokio::test]
async fn answer_callback_gives_back_what_was_recalled() {
    let no_stateid = Xdr::new().bool(false).done();
    let seq_target_1 = Xdr::new().fixed(&SESSION).u32(5).u32(0).u32(3).u32(1).u32(0).done();
    let client = session_client(
        MinorVersion::V41,
        vec![
            Step::Reply(in_session(2, &[(OP_PUTFH, 0, &[]), (OP_DELEGRETURN, 0, &[])])),
            Step::Reply(in_session(3, &[(OP_LAYOUTRETURN, 0, &no_stateid)])),
            Step::Reply(in_session(4, &[(OP_PUTFH, 0, &[]), (OP_LAYOUTRETURN, 0, &no_stateid)])),
            Step::Reply(compound_reply(&[(OP_SEQUENCE, 0, &seq_target_1)])),
        ],
    )
    .await;
    let stateid = Stateid4 { seqid: 3, other: [0xEE; 12] };

    assert!(client.answer_callback(&CbEvent::Recall { stateid, fh: FH.to_vec(), truncate: false }).await.unwrap());
    let all = CbEvent::LayoutRecall { layout_type: LayoutType4::NfsV41Files, iomode: LayoutIoMode4::Any, changed: false, recall: crate::cb::LayoutRecall4::All };
    assert!(client.answer_callback(&all).await.unwrap());
    let file = CbEvent::LayoutRecall { layout_type: LayoutType4::FlexFiles, iomode: LayoutIoMode4::Rw, changed: false, recall: crate::cb::LayoutRecall4::File { fh: FH.to_vec(), offset: 0, length: u64::MAX, stateid } };
    assert!(client.answer_callback(&file).await.unwrap());

    let sent = client.transport().sent();
    assert_eq!((sent[3].op_after_sequence(), sent[3].word(60)), (OP_PUTFH, OP_DELEGRETURN));
    assert_eq!(sent[4].op_after_sequence(), OP_LAYOUTRETURN, "a return of everything needs no filehandle");
    assert_eq!((sent[5].op_after_sequence(), sent[5].word(60)), (OP_PUTFH, OP_LAYOUTRETURN));

    assert!(client.answer_callback(&CbEvent::RecallSlot { target_highest_slotid: 1 }).await.unwrap());
    assert_eq!(client.session().unwrap().highest_usable_slot(), 1);
    assert_eq!(client.transport().sent()[6].op_count(), 1, "lone SEQUENCE sent for CB_RECALL_SLOT");
    // Nothing to send for an event that asks for nothing.
    assert!(!client.answer_callback(&CbEvent::WantsCancelled { contended: true, resourced: false }).await.unwrap());
    assert_eq!(client.transport().sent().len(), 7);
}

// ---------------------------------------------------------------------------
// NFSv4.2 helpers
// ---------------------------------------------------------------------------

/// The three ways a COPY comes out: done, started in the background, or
/// refused with the requirements the server could meet.
#[tokio::test]
async fn copy_reports_done_started_or_unmet() {
    /// PUTFH, SAVEFH, PUTFH, then the COPY result.
    fn with(last: (u32, u32, &[u8])) -> Vec<(u32, u32, &[u8])> {
        vec![(OP_PUTFH, 0, &[]), (OP_SAVEFH, 0, &[]), (OP_PUTFH, 0, &[]), last]
    }
    let done = Xdr::new().u32(0).u64(4096).u32(2).fixed(&[5; 8]).bool(true).bool(true).done();
    let started = Xdr::new().u32(1).stateid(9).u64(0).u32(0).fixed(&[0; 8]).bool(true).bool(false).done();
    let unmet = Xdr::new().bool(false).bool(true).done();
    let client = session_client(MinorVersion::V42, vec![Step::Reply(in_session(2, &with((OP_COPY, 0, &done)))), Step::Reply(in_session(3, &with((OP_COPY, 0, &started)))), Step::Reply(in_session(4, &with((OP_COPY, 10094, &unmet)))), Step::Reply(in_session(5, &with((OP_COPY, 28, &[]))))]).await;
    let request = || CopyRequest::whole_file(&FH, Stateid4::ANONYMOUS, &FH, Stateid4::ANONYMOUS);

    assert_eq!(client.copy(request()).await.unwrap(), CopyOutcome::Done { count: 4096, committed: StableHow4::FileSync, writeverf: [5; 8], requirements: CopyRequirements4 { consecutive: true, synchronous: true } });
    let CopyOutcome::Started { copy_stateid, requirements, .. } = client.copy(request()).await.unwrap() else { panic!("expected a background copy") };
    assert_eq!((copy_stateid.seqid, requirements), (9, CopyRequirements4 { consecutive: true, synchronous: false }));
    assert_eq!(client.copy(request()).await.unwrap(), CopyOutcome::Unmet(CopyRequirements4 { consecutive: false, synchronous: true }));
    assert_eq!(client.copy(request()).await.expect_err("NFS4ERR_NOSPC").nfs_status(), Some(Nfs4Status::NoSpc));
    assert!(client.transport().sent()[3].sequence().unwrap().3, "COPY must not run twice");
}

/// The size attribute alone, as GETATTR returns it.
fn size_reply(sequenceid: u32, size: u64) -> Vec<u8> {
    let attrs = Xdr::new().u32(1).u32(1 << 4).opaque(&size.to_be_bytes()).done();
    in_session(sequenceid, &[(OP_PUTFH, 0, &[]), (OP_GETATTR, 0, &attrs)])
}

fn seek_reply(sequenceid: u32, eof: bool, offset: u64) -> Vec<u8> {
    in_session(sequenceid, &[(OP_PUTFH, 0, &[]), (OP_SEEK, 0, &Xdr::new().bool(eof).u64(offset).done())])
}

#[tokio::test]
async fn data_extents_maps_data_and_holes() {
    // A 100-byte file: hole, data 10..30, hole to the end. The last SEEK
    // for data fails with NFS4ERR_NXIO, as Linux answers when none is left.
    let no_more = in_session(5, &[(OP_PUTFH, 0, &[]), (OP_SEEK, 6, &[])]);
    let client = session_client(MinorVersion::V42, vec![Step::Reply(size_reply(2, 100)), Step::Reply(seek_reply(3, false, 10)), Step::Reply(seek_reply(4, false, 30)), Step::Reply(no_more)]).await;
    let extents = client.data_extents(&FH, Stateid4::ANONYMOUS).await.unwrap();
    assert_eq!(extents, [Extent { offset: 0, length: 10, is_data: false }, Extent { offset: 10, length: 20, is_data: true }, Extent { offset: 30, length: 70, is_data: false }]);

    // All data: the hole SEEK reports end-of-file.
    let client = session_client(MinorVersion::V42, vec![Step::Reply(size_reply(2, 64)), Step::Reply(seek_reply(3, false, 0)), Step::Reply(seek_reply(4, true, 64))]).await;
    assert_eq!(client.data_extents(&FH, Stateid4::ANONYMOUS).await.unwrap(), [Extent { offset: 0, length: 64, is_data: true }]);

    // An empty file has no extents and needs no SEEK.
    let client = session_client(MinorVersion::V42, vec![Step::Reply(size_reply(2, 0))]).await;
    assert_eq!(client.data_extents(&FH, Stateid4::ANONYMOUS).await.unwrap(), []);
}

/// A server whose answers go nowhere -- data that ends where it starts, or
/// offsets behind the question -- ends the map; it does not loop.
#[tokio::test]
async fn data_extents_stops_when_the_server_makes_no_progress() {
    let client = session_client(MinorVersion::V42, vec![Step::Reply(size_reply(2, 100)), Step::Reply(seek_reply(3, false, 10)), Step::Reply(seek_reply(4, false, 10))]).await;
    let extents = client.data_extents(&FH, Stateid4::ANONYMOUS).await.unwrap();
    assert_eq!(extents, [Extent { offset: 0, length: 10, is_data: false }]);
    assert_eq!(client.transport().remaining(), 0);

    // Data "found" before the offset asked about is taken as starting there.
    let client = session_client(MinorVersion::V42, vec![Step::Reply(size_reply(2, 50)), Step::Reply(seek_reply(3, false, 0)), Step::Reply(seek_reply(4, false, 20)), Step::Reply(seek_reply(5, false, 5)), Step::Reply(seek_reply(6, false, 50))]).await;
    let extents = client.data_extents(&FH, Stateid4::ANONYMOUS).await.unwrap();
    assert_eq!(extents, [Extent { offset: 0, length: 20, is_data: true }, Extent { offset: 20, length: 30, is_data: true }]);
}

#[tokio::test]
async fn read_sparse_fills_holes_and_reports_eof_only_when_whole() {
    let segments = Xdr::new().bool(true).u32(2).u32(0).u64(0).opaque(b"abcd").u32(1).u64(4).u64(4).done();
    let past = Xdr::new().bool(true).u32(1).u32(1).u64(0).u64(1 << 40).done();
    let client = session_client(MinorVersion::V42, vec![Step::Reply(in_session(2, &[(OP_PUTFH, 0, &[]), (OP_READ_PLUS, 0, &segments)])), Step::Reply(in_session(3, &[(OP_PUTFH, 0, &[]), (OP_READ_PLUS, 0, &past)]))]).await;
    assert_eq!(client.read_sparse(&FH, Stateid4::ANONYMOUS, 0, 64).await.unwrap(), (b"abcd\0\0\0\0".to_vec(), true));
    // A hole reaching far past what was asked for: sixteen zeros, and more
    // to come.
    assert_eq!(client.read_sparse(&FH, Stateid4::ANONYMOUS, 0, 16).await.unwrap(), (vec![0; 16], false));
}

fn names_reply(sequenceid: u32, cookie: u64, names: &[&str], eof: bool) -> Vec<u8> {
    let mut body = Xdr::new().u64(cookie).u32(u32::try_from(names.len()).unwrap());
    for name in names {
        body = body.opaque(name.as_bytes());
    }
    in_session(sequenceid, &[(OP_PUTFH, 0, &[]), (OP_LISTXATTRS, 0, &body.bool(eof).done())])
}

#[tokio::test]
async fn listxattrs_pages_to_the_end_and_no_further() {
    let client = session_client(MinorVersion::V42, vec![Step::Reply(names_reply(2, 2, &["a", "b"], false)), Step::Reply(names_reply(3, 3, &["c"], true))]).await;
    assert_eq!(client.listxattrs(&FH).await.unwrap(), ["a", "b", "c"]);
    // LISTXATTRS4args: the cookie, then maxcount. PUTFH puts them at 64.
    let sent = client.transport().sent();
    assert_eq!((sent[3].word(68), sent[4].word(68)), (0, 2), "the second page resumes from the first's cookie");

    // A cookie that does not advance would list the same page for ever.
    let client = session_client(MinorVersion::V42, vec![Step::Reply(names_reply(2, 0, &["a"], false))]).await;
    assert_eq!(client.listxattrs(&FH).await.unwrap(), ["a"]);
    // So would a page with nothing in it.
    let client = session_client(MinorVersion::V42, vec![Step::Reply(names_reply(2, 9, &[], false))]).await;
    assert_eq!(client.listxattrs(&FH).await.unwrap(), [""; 0]);
}

// ---------------------------------------------------------------------------
// Error classification
// ---------------------------------------------------------------------------

#[test]
fn errors_classify_by_status() {
    let status = |s: Nfs4Status| TestError::Status(s);
    for transient in [Nfs4Status::Io, Nfs4Status::Delay, Nfs4Status::Resource, Nfs4Status::ServerFault] {
        assert!(status(transient).is_transient(), "{transient}");
    }
    assert!(!status(Nfs4Status::Acces).is_transient() && !status(Nfs4Status::Stale).is_transient() && !TestError::MissingResult.is_transient());
    assert!(status(Nfs4Status::Acces).is_permission_denied() && status(Nfs4Status::Perm).is_permission_denied());
    assert!(!status(Nfs4Status::NoEnt).is_permission_denied());
    assert!(status(Nfs4Status::NoEnt).is_not_found() && !status(Nfs4Status::Acces).is_not_found());
    assert!(status(Nfs4Status::Stale).is_stale() && !status(Nfs4Status::NoEnt).is_stale());
    assert!(status(Nfs4Status::Grace).is_grace() && !status(Nfs4Status::Delay).is_grace());
    assert!(status(Nfs4Status::StaleClientid).is_stale_clientid());
    assert!(status(Nfs4Status::Expired).is_expired());
    for lost in [Nfs4Status::BadSession, Nfs4Status::DeadSession, Nfs4Status::ConnNotBoundToSession] {
        assert!(status(lost).is_session_lost(), "{lost}");
    }
    assert!(!status(Nfs4Status::SeqMisordered).is_session_lost());
}

#[test]
fn nfs_status_is_present_only_for_what_the_server_said() {
    assert_eq!(TestError::Status(Nfs4Status::NoEnt).nfs_status(), Some(Nfs4Status::NoEnt));
    assert_eq!(TestError::MissingResult.nfs_status(), None);
    assert_eq!(TestError::Rpc(std::io::Error::other("down")).nfs_status(), None);
    assert_eq!(TestError::WrongMinorVersion { needs: MinorVersion::V42, speaking: MinorVersion::V40 }.nfs_status(), None);
}

#[test]
fn errors_say_what_went_wrong() {
    assert_eq!(TestError::WrongMinorVersion { needs: MinorVersion::V42, speaking: MinorVersion::V40 }.to_string(), "NFSv4: the operation belongs to NFSv4.2 and the client is speaking NFSv4.0");
    assert_eq!(TestError::TooLarge { limit: 8 }.to_string(), "NFSv4: data exceeds the client's 8-byte limit");
    assert_eq!(TestError::WriteStalled { offset: 3 }.to_string(), "NFSv4: WRITE at offset 3 accepted no bytes");
    assert!(TestError::Status(Nfs4Status::Acces).to_string().contains("NFS4ERR_ACCESS"));
    assert_eq!((MinorVersion::from_u32(2), MinorVersion::from_u32(3)), (Some(MinorVersion::V42), None));
    assert!(MinorVersion::V40 < MinorVersion::V41 && MinorVersion::V41 < MinorVersion::V42);
}

#[tokio::test]
async fn null_and_compound_with_tag_and_v40_migration_helpers() {
    // NULL (procedure 0) sends Void and decodes Void.
    let client = Scripted::replies(vec![Vec::new()]);
    client.null().await.unwrap();
    assert_eq!(client.transport().sent().len(), 1);

    // SETATTR failure with attrsset bitmap surfaces SetattrPartial.
    let partial_bitmap = Xdr::new().u32(1).u32(1 << 4).done();
    let client = Scripted::replies(vec![compound_reply(&[(OP_PUTFH, 0, &[]), (OP_SETATTR, Nfs4Status::Perm.as_u32(), &partial_bitmap)])]);
    let err = client.setattr(&FH, Stateid4::ANONYMOUS, Fattr4::default()).await.expect_err("partial setattr");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::Perm));
    assert!(err.is_permission_denied());
    assert!(matches!(err, Nfs4Error::SetattrPartial { status: Nfs4Status::Perm, attrsset } if attrsset == [1 << 4]));

    // SETCLIENTID CLID_INUSE surfaces ClientIdInUse(Netaddr4).
    let in_use = Xdr::new().opaque(b"tcp").opaque(b"192.0.2.5.8.1").done();
    let client = Scripted::replies(vec![compound_reply(&[(OP_SETCLIENTID, Nfs4Status::ClidInuse.as_u32(), &in_use)])]);
    let err = client.setclientid([1; 8], b"me", 0x4000_0000, "tcp", "0.0.0.0.0.0", 1).await.expect_err("in use");
    assert_eq!(err.nfs_status(), Some(Nfs4Status::ClidInuse));
    assert!(matches!(err, Nfs4Error::ClientIdInUse(addr) if addr.netid == "tcp" && addr.addr == "192.0.2.5.8.1"));

    // update_callback reuses the owner's incarnation verifier without wiping state.
    let scid_ok = Xdr::new().u64(42).fixed(&[9; 8]).done();
    let client = Scripted::replies(vec![compound_reply(&[(OP_SETCLIENTID, 0, &scid_ok)]), compound_reply(&[(OP_SETCLIENTID_CONFIRM, 0, &[])])]);
    let mut owner = Nfs4Session::new_with_verifier(42, [7; 8], b"cid", [2; 8], b"cid");
    client.update_callback(&mut owner, 0x4000_0001, "tcp", "192.0.2.8.8.1", 5).await.unwrap();
    assert_eq!(owner.confirm_verifier(), [9; 8]);
    assert!(owner.is_confirmed());

    // Referral lookup omits GETFH; guarded fs_locations and ack_lease_moved work.
    let empty_attr = vec![0u8; 8];
    let client = Scripted::replies(vec![
        compound_reply(&[(OP_PUTFH, 0, &[]), (OP_LOOKUP, 0, &[]), (OP_GETATTR, 0, &empty_attr)]),
        compound_reply(&[(OP_PUTFH, 0, &[]), (OP_GETFH, 0, &Xdr::new().opaque(&FH).done()), (OP_GETATTR, 0, &empty_attr)]),
        compound_reply(&[(OP_PUTFH, 0, &[]), (OP_GETATTR, 0, &empty_attr), (OP_RENEW, 0, &[])]),
    ]);
    assert!(client.lookup_referral(&FH, "ref").await.is_ok());
    assert_eq!(client.get_fs_locations_guarded(&FH).await.unwrap().0, FH);
    assert_eq!(client.ack_lease_moved(&FH, 42).await.unwrap(), None);
}

#[tokio::test]
async fn open_partial_getattr_does_not_leak_and_no_open_stateid_works() {
    // OPEN + GETFH succeed, GETATTR fails -> open is returned instead of leaked.
    let ops = vec![(OP_PUTFH, 0, vec![]), (OP_OPEN, 0, open_ok(0)), (OP_GETFH, 0, Xdr::new().opaque(&FH).done()), (OP_GETATTR, Nfs4Status::Acces.as_u32(), vec![])];
    let client = Scripted::replies(vec![compound_reply(&borrowed(&ops))]);
    let owner = Nfs4Session::new(1, [0; 8], b"me");
    let (open, info) = client.open_read(&owner, &FH, "secret").await.unwrap();
    assert_eq!(open.fh, FH);
    assert!(info.size.is_none());

    // RFC 9754 OPEN4_RESULT_NO_OPEN_STATEID: read uses delegation stateid,
    // close_file sends nothing, open_downgrade returns BadStateid.
    let deleg_open = Xdr::new()
        .stateid(0)
        .fixed(&[0; 20])
        .u32(crate::wire::OPEN4_RESULT_NO_OPEN_STATEID)
        .u32(0)
        .u32(1) // OPEN_DELEGATE_READ
        .stateid(5)
        .bool(false)
        .u32(0)
        .u32(0)
        .u32(0)
        .opaque(b"")
        .done();
    let ops = vec![(OP_PUTFH, 0, vec![]), (OP_OPEN, 0, deleg_open), (OP_GETFH, 0, Xdr::new().opaque(&FH).done()), (OP_GETATTR, 0, vec![0; 8])];
    let read_ok = Xdr::new().bool(true).opaque(b"ok").done();
    let client = session_client(MinorVersion::V42, vec![Step::Reply(in_session(2, &borrowed(&ops))), Step::Reply(in_session(3, &[(OP_PUTFH, 0, &[]), (OP_READ, 0, &read_ok)]))]).await;
    let owner = client.state_owner("me").await.unwrap();
    let req = OpenRequest::read("f").want(crate::wire_v41::OPEN4_SHARE_ACCESS_WANT_OPEN_XOR_DELEGATION);
    assert_eq!(req.min_minor_version(), MinorVersion::V42);
    let (mut open, _) = client.open(&owner, &FH, req).await.unwrap();
    assert!(!open.has_open_stateid());
    assert_eq!(client.read_via_open(&open, 0, 16).await.unwrap(), (b"ok".to_vec(), true));
    let before_close = client.transport().sent().len();
    client.close_file(&owner, &open).await.unwrap();
    assert_eq!(client.transport().sent().len(), before_close, "no CLOSE sent when OPEN4_RESULT_NO_OPEN_STATEID");
    assert_eq!(client.open_downgrade(&owner, &mut open, 1, 0).await.unwrap_err().nfs_status(), Some(Nfs4Status::BadStateid));
}

#[tokio::test]
async fn layoutget_trylater_device_notify_session_close_and_seek_eof_edge_cases() {
    // LAYOUTGET returns LayoutTryLater carrying will_signal_layout_avail.
    let trylater = Xdr::new().bool(true).done();
    let gdi_notify = Xdr::new().u32(1).opaque(&[]).u32(1).u32(1 << 1).done();
    let busy = compound_reply(&[(OP_DESTROY_SESSION, Nfs4Status::BackChanBusy.as_u32(), &[])]);
    let destroy_in = in_session(4, &[(OP_DESTROY_SESSION, 0, &[])]);
    let client = session_client(MinorVersion::V42, vec![Step::Reply(in_session(2, &[(OP_PUTFH, 0, &[]), (OP_LAYOUTGET, Nfs4Status::LayoutTryLater.as_u32(), &trylater)])), Step::Reply(in_session(3, &[(OP_GETDEVICEINFO, 0, &gdi_notify)])), Step::Reply(busy), Step::Reply(destroy_in)]).await;
    let err = client.layoutget(&FH, LayoutGetRequest::whole_file(LayoutType4::NfsV41Files, LayoutIoMode4::Read, Stateid4::ANONYMOUS)).await.unwrap_err();
    assert!(matches!(err, Nfs4Error::LayoutTryLater { will_signal_layout_avail: true }));
    assert_eq!(err.nfs_status(), Some(Nfs4Status::LayoutTryLater));

    // register_device_notifications sends maxcount == 0 and decodes notification bit numbers.
    let bits = client.register_device_notifications([1; 16], LayoutType4::NfsV41Files, &[1]).await.unwrap();
    assert_eq!(bits, [1]);

    // destroy_clientid rejects V40 locally.
    assert!(matches!(client.destroy_clientid(1, MinorVersion::V40).await, Err(Nfs4Error::WrongMinorVersion { .. })));

    // close_session keeps session bound on BackChanBusy; destroy_session_in_session succeeds & unbinds.
    assert_eq!(client.close_session().await.unwrap_err().nfs_status(), Some(Nfs4Status::BackChanBusy));
    assert!(client.session().is_some(), "BackChanBusy keeps session bound for retry");
    client.destroy_session_in_session().await.unwrap();
    assert!(client.session().is_none());

    // data_extents: SEEK(Hole) returning (eof = true, offset = 0) still records final data extent!
    let client = session_client(MinorVersion::V42, vec![Step::Reply(size_reply(2, 100)), Step::Reply(seek_reply(3, false, 10)), Step::Reply(seek_reply(4, true, 0))]).await;
    assert_eq!(client.data_extents(&FH, Stateid4::ANONYMOUS).await.unwrap(), [Extent { offset: 0, length: 10, is_data: false }, Extent { offset: 10, length: 90, is_data: true }]);

    // listxattrs retries on NFS4ERR_TOOSMALL and stops on cycling cookies.
    let too_small = in_session(2, &[(OP_PUTFH, 0, &[]), (OP_LISTXATTRS, Nfs4Status::TooSmall.as_u32(), &[])]);
    let client = session_client(MinorVersion::V42, vec![Step::Reply(too_small), Step::Reply(names_reply(3, 5, &["x"], false)), Step::Reply(names_reply(4, 5, &["x"], false))]).await;
    assert_eq!(client.listxattrs(&FH).await.unwrap(), ["x", "x"]);
}
