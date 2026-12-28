//! The identity a client opens and locks files under: its client ID and
//! open-owner, and in NFSv4.0 the open-owner's sequence.
//!
//! NFSv4.0 has no sessions in the v4.1 sense. "Session" here means the
//! (clientid, verifier) pair negotiated via SETCLIENTID + `SETCLIENTID_CONFIRM`
//! plus the bookkeeping needed to keep the lease alive and sequence open-owner
//! operations correctly.
//!
//! From NFSv4.1 on the same type names the open-owner and nothing more: the
//! client ID comes from `EXCHANGE_ID`, and the session's slots order requests,
//! so the owner's sequence is gone (RFC 8881 sec. 8.13).

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use crate::state::next_seqid_after;
use crate::wire::{CompoundRes, LockOwner4, OpenOwner4, Verifier4};

/// The client ID and open-owner that opens and locks are made under.
///
/// In NFSv4.0 it holds the clientid negotiated via SETCLIENTID +
/// `SETCLIENTID_CONFIRM`, the confirm verifier, the lease duration reported
/// by the server, and the open-owner's sequence.
///
/// The open-owner seqid counter is atomic, but that does not make concurrent
/// open-owner operations safe: the server processes them strictly in seqid
/// order (RFC 7530 sec. 9.1.7), so a caller must issue them one at a time and
/// record each outcome before sending the next.
///
/// One made with [`for_session`](Self::for_session) belongs to an NFSv4.1 or
/// 4.2 session and has no sequence: its seqid is always zero, and operations
/// under it may run concurrently.
#[derive(Debug)]
pub struct Nfs4Session {
    /// Server-assigned client ID.
    clientid: u64,
    /// Client incarnation verifier sent in SETCLIENTID (`nfs_client_id4.verifier`).
    client_verifier: Verifier4,
    /// Client identifier string sent in SETCLIENTID (`nfs_client_id4.id`).
    client_id: Vec<u8>,
    /// Confirm verifier from SETCLIENTID response.
    confirm_verifier: [u8; 8],
    /// Whether `SETCLIENTID_CONFIRM` has been sent.
    confirmed: bool,
    /// Server's lease duration (from GETATTR `lease_time` or default 90s).
    lease_time: Duration,
    /// Per-session open-owner. NFSv4.0 requires one seqid counter per open-owner.
    open_owner: OpenOwner4,
    /// Monotonic seqid for open-owner operations (OPEN, CLOSE, `OPEN_CONFIRM`,
    /// `OPEN_DOWNGRADE`, and a LOCK that creates a lock-owner).
    /// Starts at 1; 0 is reserved.
    seqid: AtomicU32,
    /// The owner belongs to an NFSv4.1+ session and keeps no sequence.
    sessioned: bool,
}

impl Nfs4Session {
    /// Create a new session from SETCLIENTID results.
    ///
    /// The `owner_name` becomes the opaque owner identifier in the `OpenOwner4`
    /// sent with every OPEN. Typically a per-process or hostname-based value.
    #[must_use]
    pub fn new(clientid: u64, confirm_verifier: [u8; 8], owner_name: &[u8]) -> Self {
        Self::new_with_verifier(clientid, [0; 8], owner_name, confirm_verifier, owner_name)
    }

    /// Create a new NFSv4.0 session preserving the `client_verifier` and
    /// `client_id` used in SETCLIENTID (needed for RFC 7530 sec. 16.33.5
    /// callback updates without discarding open/lock state).
    #[must_use]
    pub fn new_with_verifier(clientid: u64, client_verifier: Verifier4, id_string: &[u8], confirm_verifier: [u8; 8], owner_name: &[u8]) -> Self {
        Self { clientid, client_verifier, client_id: id_string.to_vec(), confirm_verifier, confirmed: false, lease_time: Duration::from_secs(90), open_owner: OpenOwner4 { clientid, owner: owner_name.to_vec() }, seqid: AtomicU32::new(1), sessioned: false }
    }

    /// An open-owner for a client ID that has an NFSv4.1 or 4.2 session.
    ///
    /// The seqid fields of OPEN, CLOSE, LOCK and the rest are ignored by the
    /// server in a session, and a client sends zero in them (RFC 8881
    /// sec. 8.13): [`current_seqid`](Self::current_seqid) is always zero and
    /// [`record_outcome`](Self::record_outcome) does nothing.
    #[must_use]
    pub fn for_session(clientid: u64, owner_name: &[u8]) -> Self {
        Self { clientid, client_verifier: [0; 8], client_id: owner_name.to_vec(), confirm_verifier: [0; 8], confirmed: true, lease_time: Duration::from_secs(90), open_owner: OpenOwner4 { clientid, owner: owner_name.to_vec() }, seqid: AtomicU32::new(0), sessioned: true }
    }

    /// Create another open-owner sharing this client ID (with an independent
    /// NFSv4.0 open-owner sequence starting at 1, or 0 in a session).
    #[must_use]
    pub fn new_open_owner(&self, owner_name: &[u8]) -> Self {
        Self {
            clientid: self.clientid,
            client_verifier: self.client_verifier,
            client_id: self.client_id.clone(),
            confirm_verifier: self.confirm_verifier,
            confirmed: self.confirmed,
            lease_time: self.lease_time,
            open_owner: OpenOwner4 { clientid: self.clientid, owner: owner_name.to_vec() },
            seqid: AtomicU32::new(u32::from(!self.sessioned)),
            sessioned: self.sessioned,
        }
    }

    /// Whether the owner belongs to an NFSv4.1 or 4.2 session.
    pub const fn is_sessioned(&self) -> bool {
        self.sessioned
    }

    /// Mark the session as confirmed (after `SETCLIENTID_CONFIRM` succeeds).
    pub fn mark_confirmed(&mut self) {
        self.confirmed = true;
    }

    /// Whether `SETCLIENTID_CONFIRM` has succeeded.
    pub fn is_confirmed(&self) -> bool {
        self.confirmed
    }

    /// The server-assigned client ID.
    pub fn clientid(&self) -> u64 {
        self.clientid
    }

    /// The client incarnation verifier sent in SETCLIENTID.
    #[must_use]
    pub const fn client_verifier(&self) -> Verifier4 {
        self.client_verifier
    }

    /// The opaque client identifier string sent in SETCLIENTID.
    #[must_use]
    pub fn client_id(&self) -> &[u8] {
        &self.client_id
    }

    /// The confirm verifier from SETCLIENTID.
    pub fn confirm_verifier(&self) -> [u8; 8] {
        self.confirm_verifier
    }

    /// Update the stored confirm verifier (e.g. after updating callback info).
    pub const fn set_confirm_verifier(&mut self, confirm_verifier: Verifier4) {
        self.confirm_verifier = confirm_verifier;
    }

    /// The lease duration.
    pub fn lease_time(&self) -> Duration {
        self.lease_time
    }

    /// Set the lease time (typically from GETATTR `lease_time` attribute).
    pub fn set_lease_time(&mut self, d: Duration) {
        self.lease_time = d;
    }

    /// The open owner for this session.
    pub fn open_owner(&self) -> &OpenOwner4 {
        &self.open_owner
    }

    /// A lock-owner of this client called `name`: who to ask as with LOCKT
    /// when no lock is held yet (RFC 7530 sec. 16.11).
    #[must_use]
    pub fn lock_owner(&self, name: impl Into<Vec<u8>>) -> LockOwner4 {
        LockOwner4 { clientid: self.clientid(), owner: name.into() }
    }

    /// Get the next seqid and advance the counter.
    ///
    /// Advances unconditionally, which is wrong whenever the server did not:
    /// when the operation never ran, when the call failed, or when it returned
    /// one of the errors RFC 7530 sec. 9.1.7 exempts. The client is then one
    /// ahead and every later open-owner operation fails with
    /// `NFS4ERR_BAD_SEQID`.
    #[deprecated(since = "2.0.0", note = "advances even when the server does not; send current_seqid() and call record_outcome() with the reply")]
    pub fn next_seqid(&self) -> u32 {
        self.advance_seqid()
    }

    /// The seqid to send on the next open-owner operation (OPEN, `OPEN_CONFIRM`,
    /// `OPEN_DOWNGRADE`, CLOSE, or a LOCK that creates a lock-owner).
    ///
    /// Reading it does not advance it. Once the reply is in, pass it to
    /// [`record_outcome`](Self::record_outcome).
    pub fn current_seqid(&self) -> u32 {
        self.seqid.load(Ordering::Relaxed)
    }

    /// Advance the open-owner sequence if the operation at `op_index` of `res`
    /// consumed the seqid it was sent with (see
    /// [`CompoundRes::seqid_consumed`]).
    ///
    /// When the COMPOUND itself fails to return, call nothing: the server
    /// most likely never saw the request, and if it did, re-sending the same
    /// seqid gets its cached reply rather than an error.
    pub fn record_outcome(&self, res: &CompoundRes, op_index: usize) {
        if !self.sessioned && res.seqid_consumed(op_index) {
            _ = self.advance_seqid();
        }
    }

    /// Step the open-owner seqid, wrapping past `u32::MAX` to one; returns the
    /// value it had before.
    fn advance_seqid(&self) -> u32 {
        let mut cur = self.seqid.load(Ordering::Relaxed);
        loop {
            match self.seqid.compare_exchange_weak(cur, next_seqid_after(cur), Ordering::Relaxed, Ordering::Relaxed) {
                Ok(prev) => return prev,
                Err(actual) => cur = actual,
            }
        }
    }

    // --- Crash recovery helpers ---

    /// Reset the session state for re-establishment after `NFS4ERR_STALE_CLIENTID`.
    ///
    /// Clears the confirmed flag and resets the seqid counter. The consumer
    /// should call `Nfs4Client::establish()` again to get a new clientid.
    pub fn reset(&mut self) {
        self.confirmed = false;
        self.seqid.store(u32::from(!self.sessioned), Ordering::Relaxed);
    }

    /// Whether the lease is likely expired based on elapsed time.
    ///
    /// Conservative: returns true if more than `lease_time` has passed since
    /// the last renewal. Consumers should renew well before this.
    pub fn needs_renewal(&self, elapsed_since_last_op: Duration) -> bool {
        elapsed_since_last_op >= self.lease_time
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{ResOp, ResOpData};

    /// A COMPOUND reply of PUTFH then one seqid-bearing op with `status`.
    fn reply(op_status: Option<u32>) -> CompoundRes {
        let mut results = vec![ResOp { op_code: 22, status: 0, data: ResOpData::None }];
        if let Some(status) = op_status {
            results.push(ResOp { op_code: 18, status, data: ResOpData::None });
        }
        CompoundRes { status: op_status.unwrap_or(70), tag: String::new(), results }
    }

    #[test]
    fn record_outcome_wraps_to_one() {
        let sess = Nfs4Session::new(1, [0; 8], b"test");
        sess.seqid.store(u32::MAX, Ordering::Relaxed);
        sess.record_outcome(&reply(Some(0)), 1);
        assert_eq!(sess.current_seqid(), 1, "RFC 7530 sec. 9.1.3: one, not zero, follows u32::MAX");
    }

    #[test]
    fn record_outcome_advances_only_when_the_server_did() {
        let sess = Nfs4Session::new(1, [0; 8], b"test");
        sess.record_outcome(&reply(Some(0)), 1);
        assert_eq!(sess.current_seqid(), 2, "OK advances");
        sess.record_outcome(&reply(Some(13)), 1);
        assert_eq!(sess.current_seqid(), 3, "an ordinary error advances");
        sess.record_outcome(&reply(Some(10026)), 1);
        assert_eq!(sess.current_seqid(), 3, "NFS4ERR_BAD_SEQID does not");
        sess.record_outcome(&reply(None), 1);
        assert_eq!(sess.current_seqid(), 3, "an op that never ran does not");
    }

    /// RFC 8881 sec. 8.13: in a session the owner's seqid is zero and stays
    /// zero.
    #[test]
    fn a_session_owner_keeps_no_sequence() {
        let mut owner = Nfs4Session::for_session(7, b"owner");
        assert!(owner.is_sessioned() && owner.is_confirmed());
        assert_eq!((owner.clientid(), owner.open_owner().clientid, owner.current_seqid()), (7, 7, 0));
        owner.record_outcome(&reply(Some(0)), 1);
        assert_eq!(owner.current_seqid(), 0);
        owner.reset();
        assert_eq!(owner.current_seqid(), 0);
        assert!(!Nfs4Session::new(7, [0; 8], b"owner").is_sessioned());
    }

    #[test]
    fn new_session_has_correct_initial_state() {
        let verifier = [0xAA; 8];
        let sess = Nfs4Session::new(0xDEAD_BEEF, verifier, b"nfswolf");

        assert_eq!(sess.clientid(), 0xDEAD_BEEF);
        assert_eq!(sess.confirm_verifier(), verifier);
        assert!(!sess.is_confirmed());
        assert_eq!(sess.lease_time(), Duration::from_secs(90));
        assert_eq!(sess.open_owner().clientid, 0xDEAD_BEEF);
        assert_eq!(sess.open_owner().owner, b"nfswolf");
        assert_eq!(sess.current_seqid(), 1);
    }

    #[test]
    #[expect(deprecated, reason = "the deprecated counter is still covered")]
    fn next_seqid_increments() {
        let sess = Nfs4Session::new(1, [0; 8], b"test");

        assert_eq!(sess.next_seqid(), 1);
        assert_eq!(sess.next_seqid(), 2);
        assert_eq!(sess.next_seqid(), 3);
        assert_eq!(sess.current_seqid(), 4);
    }

    #[test]
    fn mark_confirmed_sets_flag() {
        let mut sess = Nfs4Session::new(1, [0; 8], b"test");
        assert!(!sess.is_confirmed());

        sess.mark_confirmed();
        assert!(sess.is_confirmed());
    }

    #[test]
    fn set_lease_time_updates_duration() {
        let mut sess = Nfs4Session::new(1, [0; 8], b"test");
        assert_eq!(sess.lease_time(), Duration::from_secs(90));

        sess.set_lease_time(Duration::from_secs(45));
        assert_eq!(sess.lease_time(), Duration::from_secs(45));
    }

    #[test]
    fn reset_clears_confirmed_and_resets_seqid() {
        let mut sess = Nfs4Session::new(42, [0xBB; 8], b"test");
        sess.mark_confirmed();
        // Advance the seqid a few times.
        sess.record_outcome(&reply(Some(0)), 1);
        sess.record_outcome(&reply(Some(0)), 1);
        assert!(sess.is_confirmed());
        assert_eq!(sess.current_seqid(), 3);

        sess.reset();
        assert!(!sess.is_confirmed());
        assert_eq!(sess.current_seqid(), 1);
        // clientid and verifier are preserved -- reset() does not contact the
        // server; establish() returns a new session with a new clientid.
        assert_eq!(sess.clientid(), 42);
        assert_eq!(sess.confirm_verifier(), [0xBB; 8]);
    }

    #[test]
    fn needs_renewal_at_lease_boundary() {
        let sess = Nfs4Session::new(1, [0; 8], b"test");
        // Default lease is 90s.
        assert!(!sess.needs_renewal(Duration::from_secs(89)));
        assert!(sess.needs_renewal(Duration::from_secs(90)));
        assert!(sess.needs_renewal(Duration::from_mins(2)));
    }

    #[test]
    fn needs_renewal_with_custom_lease() {
        let mut sess = Nfs4Session::new(1, [0; 8], b"test");
        sess.set_lease_time(Duration::from_secs(30));

        assert!(!sess.needs_renewal(Duration::from_secs(29)));
        assert!(sess.needs_renewal(Duration::from_secs(30)));
        assert!(sess.needs_renewal(Duration::from_secs(31)));
    }

    #[test]
    fn verifier_and_additional_open_owners_share_clientid() {
        let mut s1 = Nfs4Session::new_with_verifier(77, [1; 8], b"client-id", [2; 8], b"owner-1");
        s1.mark_confirmed();
        s1.record_outcome(&reply(Some(0)), 1);
        assert_eq!((s1.client_verifier(), s1.client_id(), s1.current_seqid()), ([1; 8], b"client-id".as_slice(), 2));

        let s2 = s1.new_open_owner(b"owner-2");
        assert_eq!((s2.clientid(), s2.client_verifier(), s2.client_id(), s2.open_owner().owner.as_slice(), s2.current_seqid()), (77, [1; 8], b"client-id".as_slice(), b"owner-2".as_slice(), 1));
        assert!(s2.is_confirmed());
    }
}
