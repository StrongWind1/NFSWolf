//! NFSv4.1 sessions: the slot table that gives requests exactly-once
//! semantics.
//!
//! From NFSv4.1 on, every COMPOUND runs in a session and starts with a
//! SEQUENCE operation naming a slot and a sequence ID ([RFC 8881]
//! sec. 2.10.6). The server keeps the last reply for each slot. A request
//! with the sequence ID it last saw on a slot is a retransmission and gets
//! that reply again; one more is a new request; anything else is refused.
//! That is how a non-idempotent request survives a lost reply.
//!
//! [`Nfs41Session`] is the client's half of the arrangement: which slots are
//! free, what sequence ID each sends next, and what to do when the server's
//! view of a slot and the client's disagree. It is shared by reference among
//! tasks, each holding a different slot.
//!
//! # What the client cannot know
//!
//! When a request gets no reply -- the connection dropped -- the client
//! cannot tell whether the server ran it. This module assumes it did and
//! moves the slot on. If the assumption was wrong, the server refuses the
//! next request on that slot with `NFS4ERR_SEQ_MISORDERED`, and the slot has
//! to be brought back in step.
//!
//! That is done with a SEQUENCE sent alone, one sequence ID back, and not by
//! sending the waiting request there. The lost request may yet arrive, or
//! may have arrived since; were the waiting request sent under its sequence
//! ID, the server could answer it with the lost request's cached reply, and
//! the caller would take another request's results for its own. A lone
//! SEQUENCE has no results to mistake. Once the server accepts one, the
//! waiting request follows under the next sequence ID.
//!
//! # Retransmission
//!
//! The reply cache answers a request sent again with the same slot and
//! sequence ID. Sending it again is the transport's decision, as retries
//! always are in this stack: a transport that retransmits the same bytes
//! after a reconnect gets the cached reply, and the client above never sees
//! the failure. A transport that gives up returns an error, and the slot
//! moves on as described above.
//!
//! [RFC 8881]: https://www.rfc-editor.org/rfc/rfc8881

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use crate::ops::{ArgOp, OP_SEQUENCE};
use crate::res::{CompoundRes, ResOpData};
use crate::wire::Nfs4Status;
use crate::wire_v41::{ChannelAttrs4, SeqStatusFlags, SessionId4};

/// Most slots this client will track, whatever the server grants. A slot is
/// a dozen bytes here, but the count is the server's to choose.
const MAX_SLOTS: usize = 1024;

/// Most times one request is re-sent to bring a slot back in step with the
/// server before the disagreement is reported instead.
const MAX_RESYNC: u8 = 4;

#[derive(Debug, Clone, Copy)]
struct Slot {
    /// The sequence ID the next request on this slot sends.
    next_seqid: u32,
    /// The sequence ID of the last request the server is known to have run.
    last_acked: u32,
    /// A request is outstanding on this slot.
    in_use: bool,
    /// The slot was stepped back and the server has not yet accepted a
    /// SEQUENCE at the new position: the next thing sent on it is a
    /// SEQUENCE alone.
    out_of_step: bool,
}

#[derive(Debug)]
struct SlotTable {
    slots: Vec<Slot>,
    /// The highest slot index the client may use.
    limit: u32,
    /// Tasks waiting for a slot.
    waiters: VecDeque<Waker>,
}

impl SlotTable {
    fn in_use(&self) -> impl Iterator<Item = u32> + '_ {
        self.slots.iter().enumerate().filter(|(_, s)| s.in_use).filter_map(|(i, _)| u32::try_from(i).ok())
    }
}

/// A slot held for one request.
///
/// Give it back with [`Nfs41Session::complete`] when the reply arrives, or
/// [`Nfs41Session::abandon`] when none does. A reservation that is simply
/// dropped keeps its slot out of use for the life of the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "a reserved slot stays in use until it is completed or abandoned"]
pub struct SlotReservation {
    /// The slot.
    pub slot_id: u32,
    /// The sequence ID to send.
    pub sequence_id: u32,
    /// The highest slot the client has a request outstanding on, this one
    /// included: what SEQUENCE reports as `sa_highest_slotid`.
    pub highest_slotid: u32,
    /// How many times this request has been re-sent to resynchronise.
    resyncs: u8,
    /// The reservation is for a SEQUENCE sent alone to bring the slot back
    /// in step, not for the caller's request.
    resync: bool,
}

impl SlotReservation {
    /// Whether this reservation is for a lone SEQUENCE that brings the slot
    /// back in step ([`SlotOutcome::Resync`]).
    #[must_use]
    pub const fn is_resync(&self) -> bool {
        self.resync
    }
}

/// What a SEQUENCE reply means for the slot it was sent on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum SlotOutcome {
    /// The server ran the request, or answered it from its reply cache. The
    /// slot is free again.
    Done,
    /// The slot is in step with the server again, at a different sequence
    /// ID than the request was sent with. Send the same operations again
    /// with this reservation; the slot is still held.
    Resend(SlotReservation),
    /// The client's sequence ID for the slot is ahead of the server's. Send
    /// SEQUENCE alone with this reservation
    /// ([`sequence_op`](Nfs41Session::sequence_op) and nothing else) and
    /// pass the reply to [`complete`](Nfs41Session::complete); the slot is
    /// still held.
    Resync(SlotReservation),
    /// SEQUENCE failed and the request did not run. The slot is free and its
    /// sequence ID unchanged, as RFC 8881 sec. 18.46.3 requires.
    Failed(Nfs4Status),
}

/// An NFSv4.1 session, as `CREATE_SESSION` established it.
#[derive(Debug)]
pub struct Nfs41Session {
    clientid: u64,
    sessionid: SessionId4,
    flags: u32,
    fore_chan: ChannelAttrs4,
    back_chan: ChannelAttrs4,
    table: Mutex<SlotTable>,
    /// `SEQ4_STATUS_*` bits seen since they were last taken.
    status_flags: AtomicU32,
}

impl Nfs41Session {
    /// A session from the results of `EXCHANGE_ID` and `CREATE_SESSION`.
    ///
    /// The slot table has `fore_chan.maxrequests` slots, each starting at
    /// sequence ID 1 (RFC 8881 sec. 2.10.6.1).
    #[must_use]
    pub fn new(clientid: u64, sessionid: SessionId4, flags: u32, fore_chan: ChannelAttrs4, back_chan: ChannelAttrs4) -> Self {
        let count = (fore_chan.maxrequests as usize).clamp(1, MAX_SLOTS);
        let slots = vec![Slot { next_seqid: 1, last_acked: 0, in_use: false, out_of_step: false }; count];
        let limit = u32::try_from(count - 1).unwrap_or(u32::MAX);
        Self { clientid, sessionid, flags, fore_chan, back_chan, table: Mutex::new(SlotTable { slots, limit, waiters: VecDeque::new() }), status_flags: AtomicU32::new(0) }
    }

    fn table(&self) -> MutexGuard<'_, SlotTable> {
        // Every update to the table completes under the lock, so a panic
        // elsewhere cannot leave it half-changed.
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The client ID the session belongs to.
    #[must_use]
    pub const fn clientid(&self) -> u64 {
        self.clientid
    }

    /// The session ID.
    #[must_use]
    pub const fn session_id(&self) -> &SessionId4 {
        &self.sessionid
    }

    /// The `CREATE_SESSION4_FLAG_*` bits the server accepted.
    #[must_use]
    pub const fn flags(&self) -> u32 {
        self.flags
    }

    /// The fore channel's negotiated limits.
    #[must_use]
    pub const fn fore_chan(&self) -> &ChannelAttrs4 {
        &self.fore_chan
    }

    /// The backchannel's negotiated limits.
    #[must_use]
    pub const fn back_chan(&self) -> &ChannelAttrs4 {
        &self.back_chan
    }

    /// How many slots the table has.
    #[must_use]
    pub fn slot_count(&self) -> u32 {
        u32::try_from(self.table().slots.len()).unwrap_or(u32::MAX)
    }

    /// The highest slot the client may currently use.
    #[must_use]
    pub fn highest_usable_slot(&self) -> u32 {
        self.table().limit
    }

    /// How many slots have a request outstanding.
    #[must_use]
    pub fn slots_in_use(&self) -> u32 {
        u32::try_from(self.table().in_use().count()).unwrap_or(u32::MAX)
    }

    /// The sequence ID slot `slot_id` sends next.
    #[must_use]
    pub fn slot_seqid(&self, slot_id: u32) -> Option<u32> {
        self.table().slots.get(slot_id as usize).map(|s| s.next_seqid)
    }

    /// Whether the request sent on slot `slot_id` with `sequence_id` is
    /// still waiting for its reply.
    ///
    /// What a callback's referring calls are checked against (RFC 8881
    /// sec. 2.10.6.3): a callback naming a request whose reply the client
    /// has not seen has overtaken that reply.
    #[must_use]
    pub fn awaits_reply(&self, slot_id: u32, sequence_id: u32) -> bool {
        self.table().slots.get(slot_id as usize).is_some_and(|s| s.in_use && s.next_seqid == sequence_id)
    }

    /// `SEQ4_STATUS_*` bits currently accumulated, without clearing them.
    #[must_use]
    pub fn status_flags(&self) -> SeqStatusFlags {
        SeqStatusFlags(self.status_flags.load(Ordering::Relaxed))
    }

    /// `SEQ4_STATUS_*` bits the server has set since this was last called
    /// (RFC 8881 sec. 18.46.3), cleared by the call.
    ///
    /// These are how a server says the backchannel is down, that it
    /// restarted and state must be reclaimed, or that it revoked something.
    pub fn take_status_flags(&self) -> u32 {
        self.status_flags.swap(0, Ordering::Relaxed)
    }

    /// Like [`take_status_flags`](Self::take_status_flags), returning a
    /// typed [`SeqStatusFlags`] wrapper.
    pub fn take_status_flags_typed(&self) -> SeqStatusFlags {
        SeqStatusFlags(self.take_status_flags())
    }

    /// Use no slot above `target`, as a `CB_RECALL_SLOT` asks (RFC 8881
    /// sec. 20.8). Requests already outstanding on higher slots finish
    /// normally.
    pub fn set_target_highest_slotid(&self, target: u32) {
        let mut table = self.table();
        let top = u32::try_from(table.slots.len().saturating_sub(1)).unwrap_or(u32::MAX);
        let new_limit = target.min(top);
        let grew = new_limit > table.limit;
        table.limit = new_limit;
        if grew {
            Self::wake_all(&mut table);
        }
    }

    /// The lowest free slot, if there is one.
    ///
    /// The lowest is always chosen, so a client that needs few slots uses
    /// few, and a server that wants to shrink the table can.
    pub fn try_allocate_slot(&self) -> Option<SlotReservation> {
        let mut table = self.table();
        let limit = table.limit as usize;
        let index = table.slots.iter().take(limit.saturating_add(1)).position(|s| !s.in_use)?;
        let slot = table.slots.get_mut(index)?;
        slot.in_use = true;
        let sequence_id = slot.next_seqid;
        // A slot left out of step by a resynchronisation that did not finish
        // starts with a lone SEQUENCE again.
        let resync = slot.out_of_step;
        let slot_id = u32::try_from(index).ok()?;
        let highest_slotid = table.in_use().max().unwrap_or(slot_id);
        Some(SlotReservation { slot_id, sequence_id, highest_slotid, resyncs: 0, resync })
    }

    /// A free slot, waiting for one if all are in use.
    pub const fn allocate_slot(&self) -> AllocateSlot<'_> {
        AllocateSlot { session: self }
    }

    /// The SEQUENCE operation for a request on `reservation`.
    ///
    /// `cachethis` asks the server to keep the whole reply for replay; set
    /// it when the COMPOUND has an operation that must not run twice
    /// ([`ArgOp::is_non_idempotent`]).
    #[must_use]
    pub const fn sequence_op(&self, reservation: &SlotReservation, cachethis: bool) -> ArgOp {
        ArgOp::Sequence { sessionid: self.sessionid, sequenceid: reservation.sequence_id, slotid: reservation.slot_id, highest_slotid: reservation.highest_slotid, cachethis }
    }

    /// Account for the reply to a request sent on `reservation`.
    pub fn complete(&self, reservation: SlotReservation, res: &CompoundRes) -> SlotOutcome {
        let mut table = self.table();
        let index = reservation.slot_id as usize;
        let table_top = u32::try_from(table.slots.len().saturating_sub(1)).unwrap_or(u32::MAX);
        if index >= table.slots.len() {
            return SlotOutcome::Failed(Nfs4Status::BadSlot);
        }

        // A reply with no SEQUENCE result at all -- an empty result array,
        // as for NFS4ERR_MINOR_VERS_MISMATCH -- ran nothing.
        let Some(first) = res.results.first().filter(|op| op.op_code == OP_SEQUENCE) else {
            return Self::release_and_fail(&mut table, index, res.nfs_status());
        };

        match first.nfs_status() {
            Nfs4Status::Ok => self.complete_ok(&mut table, index, table_top, reservation, &first.data),
            // The server expected an earlier sequence ID: the client is
            // ahead, having assumed a lost request ran. Try one back, with a
            // SEQUENCE alone (see the module documentation for why alone).
            Nfs4Status::SeqMisordered if table.slots.get(index).is_some_and(|s| reservation.sequence_id.wrapping_sub(s.last_acked) > 1) && reservation.resyncs < MAX_RESYNC => {
                let sequence_id = reservation.sequence_id.wrapping_sub(1);
                if let Some(slot) = table.slots.get_mut(index) {
                    slot.next_seqid = sequence_id;
                    slot.out_of_step = true;
                }
                let highest_slotid = table.in_use().max().unwrap_or(reservation.slot_id);
                SlotOutcome::Resync(SlotReservation { sequence_id, highest_slotid, resyncs: reservation.resyncs + 1, resync: true, ..reservation })
            },
            // The server took this for a retransmission of another request:
            // the sequence ID was used after all. Move past it.
            Nfs4Status::SeqFalseRetry if reservation.resyncs < MAX_RESYNC => {
                let sequence_id = reservation.sequence_id.wrapping_add(1);
                if let Some(slot) = table.slots.get_mut(index) {
                    slot.last_acked = reservation.sequence_id;
                    slot.next_seqid = sequence_id;
                    slot.out_of_step = false;
                }
                let highest_slotid = table.in_use().max().unwrap_or(reservation.slot_id);
                SlotOutcome::Resend(SlotReservation { sequence_id, highest_slotid, resyncs: reservation.resyncs + 1, resync: false, ..reservation })
            },
            status => {
                if status == Nfs4Status::BadSlot && reservation.slot_id > 0 {
                    // The server has retired this slot and those above it.
                    table.limit = table.limit.min(reservation.slot_id - 1);
                } else if status == Nfs4Status::BadHighSlot && reservation.highest_slotid > 0 {
                    // sa_highest_slotid exceeded the server's slot table.
                    table.limit = table.limit.min(reservation.highest_slotid - 1);
                }
                Self::release_and_fail(&mut table, index, status)
            },
        }
    }

    fn complete_ok(&self, table: &mut SlotTable, index: usize, table_top: u32, reservation: SlotReservation, data: &ResOpData) -> SlotOutcome {
        let mut grew = false;
        if let ResOpData::Sequence { sessionid, sequenceid, slotid, highest_slotid, target_highest_slotid, status_flags } = data {
            if *sessionid != self.sessionid {
                return Self::release_and_fail(table, index, Nfs4Status::BadSession);
            }
            if *sequenceid != reservation.sequence_id || *slotid != reservation.slot_id {
                return Self::release_and_fail(table, index, Nfs4Status::SeqMisordered);
            }
            // The server will accept slots up to highest_slotid and would
            // like no more than target used.
            let new_limit = (*highest_slotid).min(*target_highest_slotid).min(table_top);
            grew = new_limit > table.limit;
            table.limit = new_limit;
            let _prev = self.status_flags.fetch_or(*status_flags, Ordering::Relaxed);
        }

        let sequence_id = reservation.sequence_id.wrapping_add(1);
        if reservation.resync {
            // The lone SEQUENCE was accepted: the slot is in step, and the
            // request that was waiting goes out under the next sequence ID.
            if let Some(slot) = table.slots.get_mut(index) {
                slot.last_acked = reservation.sequence_id;
                slot.next_seqid = sequence_id;
                slot.out_of_step = false;
            }
            let highest_slotid = table.in_use().max().unwrap_or(reservation.slot_id);
            if grew {
                Self::wake_all(table);
            }
            return SlotOutcome::Resend(SlotReservation { sequence_id, highest_slotid, resync: false, ..reservation });
        }

        if let Some(slot) = table.slots.get_mut(index) {
            slot.last_acked = reservation.sequence_id;
            slot.next_seqid = sequence_id;
            slot.in_use = false;
        }
        if grew {
            Self::wake_all(table);
        } else {
            Self::wake_one(table);
        }
        SlotOutcome::Done
    }

    fn release_and_fail(table: &mut SlotTable, index: usize, status: Nfs4Status) -> SlotOutcome {
        if let Some(slot) = table.slots.get_mut(index) {
            slot.in_use = false;
        }
        Self::wake_one(table);
        SlotOutcome::Failed(status)
    }

    /// Give back a slot whose request got no reply.
    ///
    /// The server may or may not have run the request. The slot moves on as
    /// if it had; see the module documentation for why that is recoverable
    /// either way.
    pub fn abandon(&self, reservation: SlotReservation) {
        let mut table = self.table();
        if let Some(slot) = table.slots.get_mut(reservation.slot_id as usize) {
            // A lone SEQUENCE that got no reply leaves the slot where the
            // resynchronisation was: still out of step, to be tried again.
            if !reservation.resync {
                slot.next_seqid = reservation.sequence_id.wrapping_add(1);
            }
            slot.in_use = false;
        }
        Self::wake_one(&mut table);
    }

    /// Give back a slot whose request was never sent: the slot is as it was.
    pub fn release_unsent(&self, reservation: SlotReservation) {
        let mut table = self.table();
        if let Some(slot) = table.slots.get_mut(reservation.slot_id as usize) {
            slot.in_use = false;
        }
        Self::wake_one(&mut table);
    }

    fn wake_one(table: &mut SlotTable) {
        if let Some(waker) = table.waiters.pop_front() {
            waker.wake();
        }
    }

    fn wake_all(table: &mut SlotTable) {
        while let Some(waker) = table.waiters.pop_front() {
            waker.wake();
        }
    }
}

/// The future [`Nfs41Session::allocate_slot`] returns: resolves to a slot
/// once one is free.
#[derive(Debug)]
#[must_use = "futures do nothing unless awaited"]
pub struct AllocateSlot<'a> {
    session: &'a Nfs41Session,
}

impl Future for AllocateSlot<'_> {
    type Output = SlotReservation;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some(reservation) = self.session.try_allocate_slot() {
            return Poll::Ready(reservation);
        }
        // Register, then look again: a slot freed between the first look and
        // the registration would otherwise be missed.
        self.session.table().waiters.push_back(cx.waker().clone());
        match self.session.try_allocate_slot() {
            Some(reservation) => Poll::Ready(reservation),
            None => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::res::ResOp;

    const SESSION: SessionId4 = [0xAA; 16];

    fn session(slots: u32) -> Nfs41Session {
        Nfs41Session::new(0xDEAD_BEEF, SESSION, 0, ChannelAttrs4 { maxrequests: slots, ..ChannelAttrs4::default_fore() }, ChannelAttrs4::default_back())
    }

    /// A reply whose SEQUENCE succeeded, granting slots up to `highest`.
    fn ok(r: &SlotReservation, highest: u32, target: u32, flags: u32) -> CompoundRes {
        CompoundRes { status: 0, tag: String::new(), results: vec![ResOp { op_code: OP_SEQUENCE, status: 0, data: ResOpData::Sequence { sessionid: SESSION, sequenceid: r.sequence_id, slotid: r.slot_id, highest_slotid: highest, target_highest_slotid: target, status_flags: flags } }] }
    }

    /// A reply whose SEQUENCE failed with `status`.
    fn failed(status: Nfs4Status) -> CompoundRes {
        CompoundRes { status: status.as_u32(), tag: String::new(), results: vec![ResOp { op_code: OP_SEQUENCE, status: status.as_u32(), data: ResOpData::None }] }
    }

    #[test]
    fn a_new_session_starts_every_slot_at_sequence_one() {
        let s = session(4);
        assert_eq!((s.clientid(), s.session_id(), s.slot_count(), s.highest_usable_slot(), s.slots_in_use()), (0xDEAD_BEEF, &SESSION, 4, 3, 0));
        for slot in 0..4 {
            assert_eq!(s.slot_seqid(slot), Some(1));
        }
        assert_eq!(s.slot_seqid(4), None);
    }

    #[test]
    fn the_lowest_free_slot_is_used_and_reports_the_highest_in_use() {
        let s = session(4);
        let first = s.try_allocate_slot().unwrap();
        let second = s.try_allocate_slot().unwrap();
        let third = s.try_allocate_slot().unwrap();
        assert_eq!((first.slot_id, second.slot_id, third.slot_id), (0, 1, 2));
        assert_eq!((first.highest_slotid, second.highest_slotid, third.highest_slotid), (0, 1, 2));
        // Freeing the middle one makes it the next choice; slot 2 is still
        // the highest outstanding.
        assert_eq!(s.complete(second, &ok(&second, 3, 3, 0)), SlotOutcome::Done);
        let again = s.try_allocate_slot().unwrap();
        assert_eq!((again.slot_id, again.sequence_id, again.highest_slotid), (1, 2, 2));
        let fourth = s.try_allocate_slot().unwrap();
        assert_eq!(fourth.slot_id, 3);
        assert!(s.try_allocate_slot().is_none());
        assert_eq!(s.slots_in_use(), 4);
    }

    #[test]
    fn a_successful_sequence_advances_the_slot() {
        let s = session(2);
        let r = s.try_allocate_slot().unwrap();
        assert_eq!(s.sequence_op(&r, true), ArgOp::Sequence { sessionid: SESSION, sequenceid: 1, slotid: 0, highest_slotid: 0, cachethis: true });
        assert_eq!(s.complete(r, &ok(&r, 1, 1, 0)), SlotOutcome::Done);
        assert_eq!(s.slot_seqid(0), Some(2));
        assert_eq!(s.slots_in_use(), 0);
    }

    /// RFC 8881 sec. 2.10.6.1: after 0xFFFFFFFF comes zero.
    #[test]
    fn sequence_ids_wrap_to_zero() {
        let s = session(1);
        s.table().slots[0].next_seqid = u32::MAX;
        s.table().slots[0].last_acked = u32::MAX - 1;
        let r = s.try_allocate_slot().unwrap();
        assert_eq!(r.sequence_id, u32::MAX);
        assert_eq!(s.complete(r, &ok(&r, 0, 0, 0)), SlotOutcome::Done);
        assert_eq!(s.slot_seqid(0), Some(0));
    }

    /// RFC 8881 sec. 18.46.3: when SEQUENCE fails, the slot does not change.
    #[test]
    fn a_failed_sequence_leaves_the_slot_unchanged() {
        let s = session(2);
        // RETRY_UNCACHED_REP is never SEQUENCE's own status when SEQUENCE
        // comes first (RFC 8881 sec. 2.10.6.1.3); a server that sends it
        // there gets no special treatment.
        for status in [Nfs4Status::Delay, Nfs4Status::BadSession, Nfs4Status::DeadSession, Nfs4Status::ConnNotBoundToSession, Nfs4Status::SeqMisordered, Nfs4Status::RetryUncachedRep] {
            let r = s.try_allocate_slot().unwrap();
            assert_eq!(s.complete(r, &failed(status)), SlotOutcome::Failed(status), "{status}");
            assert_eq!(s.slot_seqid(0), Some(1), "{status}");
            assert_eq!(s.slots_in_use(), 0, "{status}");
        }
    }

    /// A request that got no reply is assumed to have run. If it did, the
    /// next request on the slot simply succeeds.
    #[test]
    fn after_a_lost_reply_the_slot_moves_on() {
        let s = session(1);
        let lost = s.try_allocate_slot().unwrap();
        s.abandon(lost);
        let next = s.try_allocate_slot().unwrap();
        assert_eq!(next.sequence_id, 2);
        assert_eq!(s.complete(next, &ok(&next, 0, 0, 0)), SlotOutcome::Done);
        assert_eq!(s.slot_seqid(0), Some(3));
    }

    /// If the lost request never reached the server, the server refuses the
    /// next one as misordered. The slot is brought back in step with a lone
    /// SEQUENCE one back, and the waiting request follows it.
    #[test]
    fn after_a_lost_request_the_slot_is_resynchronised() {
        let s = session(1);
        let lost = s.try_allocate_slot().unwrap();
        s.abandon(lost);
        let next = s.try_allocate_slot().unwrap();
        assert_eq!((next.sequence_id, next.is_resync()), (2, false));

        let SlotOutcome::Resync(probe) = s.complete(next, &failed(Nfs4Status::SeqMisordered)) else { panic!("expected a resync") };
        assert_eq!((probe.slot_id, probe.sequence_id, probe.is_resync()), (0, 1, true));
        assert_eq!(s.slots_in_use(), 1, "the slot is still held");

        // The server accepts the lone SEQUENCE: the request goes out after it.
        let SlotOutcome::Resend(retry) = s.complete(probe, &ok(&probe, 0, 0, 0)) else { panic!("expected a resend") };
        assert_eq!((retry.sequence_id, retry.is_resync()), (2, false));
        assert_eq!(s.slots_in_use(), 1);
        assert_eq!(s.complete(retry, &ok(&retry, 0, 0, 0)), SlotOutcome::Done);
        assert_eq!((s.slot_seqid(0), s.slots_in_use()), (Some(3), 0));
    }

    /// A resynchronisation cut short -- the server too busy to answer the
    /// lone SEQUENCE, or the connection gone -- leaves the slot marked, and
    /// the next request on it starts with a lone SEQUENCE again.
    #[test]
    fn an_unfinished_resync_is_taken_up_by_the_next_request() {
        let s = session(1);
        let lost = s.try_allocate_slot().unwrap();
        s.abandon(lost);
        let next = s.try_allocate_slot().unwrap();
        let SlotOutcome::Resync(probe) = s.complete(next, &failed(Nfs4Status::SeqMisordered)) else { panic!("expected a resync") };
        assert_eq!(s.complete(probe, &failed(Nfs4Status::Delay)), SlotOutcome::Failed(Nfs4Status::Delay));
        assert_eq!(s.slots_in_use(), 0);

        let again = s.try_allocate_slot().unwrap();
        assert_eq!((again.sequence_id, again.is_resync()), (1, true), "a lone SEQUENCE first");
        // This one gets no reply at all; the slot stays as it was.
        s.abandon(again);
        let third = s.try_allocate_slot().unwrap();
        assert_eq!((third.sequence_id, third.is_resync()), (1, true));
        let SlotOutcome::Resend(request) = s.complete(third, &ok(&third, 0, 0, 0)) else { panic!("expected a resend") };
        assert_eq!((request.sequence_id, request.is_resync()), (2, false));
        assert_eq!(s.complete(request, &ok(&request, 0, 0, 0)), SlotOutcome::Done);
        let clean = s.try_allocate_slot().unwrap();
        assert_eq!((clean.sequence_id, clean.is_resync()), (3, false), "the slot is in step again");
    }

    /// The lost request arrived after all, between the refusal and the lone
    /// SEQUENCE: the server sees the SEQUENCE as a retransmission that does
    /// not match. The sequence ID is spent either way, and the waiting
    /// request goes out under the next.
    #[test]
    fn a_resync_that_meets_the_lost_request_moves_past_it() {
        let s = session(1);
        let lost = s.try_allocate_slot().unwrap();
        s.abandon(lost);
        let next = s.try_allocate_slot().unwrap();
        let SlotOutcome::Resync(probe) = s.complete(next, &failed(Nfs4Status::SeqMisordered)) else { panic!("expected a resync") };
        let SlotOutcome::Resend(retry) = s.complete(probe, &failed(Nfs4Status::SeqFalseRetry)) else { panic!("expected a resend") };
        assert_eq!((retry.sequence_id, retry.is_resync()), (2, false));
        assert_eq!(s.complete(retry, &ok(&retry, 0, 0, 0)), SlotOutcome::Done);
        assert_eq!(s.slot_seqid(0), Some(3));
    }

    /// Several requests lost in a row are walked back one at a time, and a
    /// server that keeps refusing is eventually reported, not retried forever.
    #[test]
    fn stepping_back_is_bounded() {
        let s = session(1);
        for _ in 0..3 {
            let lost = s.try_allocate_slot().unwrap();
            s.abandon(lost);
        }
        let mut r = s.try_allocate_slot().unwrap();
        assert_eq!(r.sequence_id, 4);
        let mut sent = vec![r.sequence_id];
        loop {
            match s.complete(r, &failed(Nfs4Status::SeqMisordered)) {
                SlotOutcome::Resync(next) => {
                    assert!(next.is_resync());
                    sent.push(next.sequence_id);
                    r = next;
                },
                SlotOutcome::Failed(status) => {
                    assert_eq!(status, Nfs4Status::SeqMisordered);
                    break;
                },
                SlotOutcome::Done | SlotOutcome::Resend(_) => panic!("a refusal is neither done nor in step"),
            }
        }
        // Down to the first sequence ID never acknowledged, then no further.
        assert_eq!(sent, [4, 3, 2, 1]);
        assert_eq!(s.slots_in_use(), 0);
    }

    /// The server says the sequence ID belongs to a different request: it
    /// was used after all, so move past it.
    #[test]
    fn a_false_retry_moves_the_slot_forward() {
        let s = session(1);
        let r = s.try_allocate_slot().unwrap();
        let SlotOutcome::Resend(retry) = s.complete(r, &failed(Nfs4Status::SeqFalseRetry)) else { panic!("expected a resend") };
        assert_eq!(retry.sequence_id, 2);
        assert_eq!(s.complete(retry, &ok(&retry, 0, 0, 0)), SlotOutcome::Done);
        assert_eq!(s.slot_seqid(0), Some(3));
    }

    #[test]
    fn the_server_can_shrink_and_grow_the_usable_slots() {
        let s = session(8);
        let r = s.try_allocate_slot().unwrap();
        // The server accepts slots up to 5 but would like only 0 and 1 used.
        assert_eq!(s.complete(r, &ok(&r, 5, 1, 0)), SlotOutcome::Done);
        assert_eq!(s.highest_usable_slot(), 1);
        let a = s.try_allocate_slot().unwrap();
        let b = s.try_allocate_slot().unwrap();
        assert!(s.try_allocate_slot().is_none(), "slots above the target are not used");
        // Later it raises the target again, but never past the table.
        assert_eq!(s.complete(a, &ok(&a, 100, 100, 0)), SlotOutcome::Done);
        assert_eq!(s.highest_usable_slot(), 7);
        s.abandon(b);
        // CB_RECALL_SLOT.
        s.set_target_highest_slotid(2);
        assert_eq!(s.highest_usable_slot(), 2);
        s.set_target_highest_slotid(500);
        assert_eq!(s.highest_usable_slot(), 7);
    }

    #[test]
    fn a_retired_slot_lowers_the_limit() {
        let s = session(4);
        let _a = s.try_allocate_slot().unwrap();
        let _b = s.try_allocate_slot().unwrap();
        let c = s.try_allocate_slot().unwrap();
        assert_eq!(s.complete(c, &failed(Nfs4Status::BadSlot)), SlotOutcome::Failed(Nfs4Status::BadSlot));
        assert_eq!(s.highest_usable_slot(), 1);
    }

    #[test]
    fn status_flags_accumulate_until_taken() {
        let s = session(1);
        let r = s.try_allocate_slot().unwrap();
        assert_eq!(s.complete(r, &ok(&r, 0, 0, 0x1)), SlotOutcome::Done);
        let r = s.try_allocate_slot().unwrap();
        assert_eq!(s.complete(r, &ok(&r, 0, 0, 0x100)), SlotOutcome::Done);
        assert_eq!(s.take_status_flags(), 0x101);
        assert_eq!(s.take_status_flags(), 0);
    }

    #[test]
    fn a_reply_without_a_sequence_result_frees_the_slot_unchanged() {
        let s = session(1);
        let r = s.try_allocate_slot().unwrap();
        let empty = CompoundRes { status: Nfs4Status::MinorVersMismatch.as_u32(), tag: String::new(), results: vec![] };
        assert_eq!(s.complete(r, &empty), SlotOutcome::Failed(Nfs4Status::MinorVersMismatch));
        assert_eq!(s.slot_seqid(0), Some(1));
        let r = s.try_allocate_slot().unwrap();
        s.release_unsent(r);
        assert_eq!(s.slot_seqid(0), Some(1));
        assert_eq!(s.slots_in_use(), 0);
    }

    /// A task waiting for a slot is woken when one is given back.
    #[test]
    fn a_waiter_is_woken_when_a_slot_frees() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicUsize;
        use std::task::Wake;

        struct Count(AtomicUsize);
        impl Wake for Count {
            fn wake(self: Arc<Self>) {
                let _n = self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let s = session(1);
        let held = s.try_allocate_slot().unwrap();
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&count));
        let mut cx = Context::from_waker(&waker);

        let mut waiting = std::pin::pin!(s.allocate_slot());
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        assert_eq!(count.0.load(Ordering::Relaxed), 0);
        assert_eq!(s.complete(held, &ok(&held, 0, 0, 0)), SlotOutcome::Done);
        assert_eq!(count.0.load(Ordering::Relaxed), 1, "the waiter was woken");
        let Poll::Ready(got) = waiting.as_mut().poll(&mut cx) else { panic!("a slot is free now") };
        assert_eq!((got.slot_id, got.sequence_id), (0, 2));
    }

    #[test]
    fn the_table_size_is_bounded() {
        assert_eq!(session(0).slot_count(), 1);
        assert_eq!(session(u32::MAX).slot_count(), 1024);
    }

    #[test]
    fn echoed_sequence_fields_are_validated() {
        let s = session(2);
        let r = s.try_allocate_slot().unwrap();
        let bad_sid = CompoundRes { status: 0, tag: String::new(), results: vec![ResOp { op_code: OP_SEQUENCE, status: 0, data: ResOpData::Sequence { sessionid: [0xBB; 16], sequenceid: r.sequence_id, slotid: r.slot_id, highest_slotid: 1, target_highest_slotid: 1, status_flags: 0 } }] };
        assert_eq!(s.complete(r, &bad_sid), SlotOutcome::Failed(Nfs4Status::BadSession));
        assert_eq!((s.slot_seqid(0), s.slots_in_use()), (Some(1), 0));

        let r = s.try_allocate_slot().unwrap();
        let bad_seq = CompoundRes { status: 0, tag: String::new(), results: vec![ResOp { op_code: OP_SEQUENCE, status: 0, data: ResOpData::Sequence { sessionid: SESSION, sequenceid: r.sequence_id + 9, slotid: r.slot_id, highest_slotid: 1, target_highest_slotid: 1, status_flags: 0 } }] };
        assert_eq!(s.complete(r, &bad_seq), SlotOutcome::Failed(Nfs4Status::SeqMisordered));
        assert_eq!((s.slot_seqid(0), s.slots_in_use()), (Some(1), 0));
    }

    #[test]
    fn resync_updates_limit_flags_and_highest_slotid() {
        let s = session(4);
        let lost = s.try_allocate_slot().unwrap();
        s.abandon(lost);
        let a = s.try_allocate_slot().unwrap();
        let b = s.try_allocate_slot().unwrap();
        assert_eq!((a.slot_id, b.slot_id), (0, 1));

        let SlotOutcome::Resync(probe) = s.complete(a, &failed(Nfs4Status::SeqMisordered)) else { panic!("expected resync") };
        assert_eq!(probe.highest_slotid, 1, "slot 1 is still in use");
        // Complete slot 1 while slot 0 is probing, then finish probe with flags & smaller target.
        assert_eq!(s.complete(b, &ok(&b, 3, 3, 0)), SlotOutcome::Done);
        let SlotOutcome::Resend(retry) = s.complete(probe, &ok(&probe, 3, 2, 0x0040)) else { panic!("expected resend") };
        assert_eq!(retry.highest_slotid, 0, "recomputed after slot 1 finished");
        assert_eq!(s.highest_usable_slot(), 2);
        assert!(s.status_flags().has_state_revoked());
        assert_eq!(s.take_status_flags_typed().0, 0x0040);
        assert_eq!(s.status_flags().0, 0);
        assert_eq!(s.complete(retry, &ok(&retry, 3, 2, 0)), SlotOutcome::Done);
    }

    #[test]
    fn bad_high_slot_lowers_limit_and_growth_wakes_all_waiters() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicUsize;
        use std::task::Wake;

        struct Count(AtomicUsize);
        impl Wake for Count {
            fn wake(self: Arc<Self>) {
                let _n = self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let s = session(4);
        let a = s.try_allocate_slot().unwrap();
        let b = s.try_allocate_slot().unwrap();
        let c = s.try_allocate_slot().unwrap();
        assert_eq!(c.highest_slotid, 2);
        assert_eq!(s.complete(c, &failed(Nfs4Status::BadHighSlot)), SlotOutcome::Failed(Nfs4Status::BadHighSlot));
        assert_eq!(s.highest_usable_slot(), 1);

        // Two tasks wait because slots 0 and 1 are both busy.
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&count));
        let mut cx = Context::from_waker(&waker);
        let mut w1 = std::pin::pin!(s.allocate_slot());
        let mut w2 = std::pin::pin!(s.allocate_slot());
        assert!(w1.as_mut().poll(&mut cx).is_pending());
        assert!(w2.as_mut().poll(&mut cx).is_pending());

        // Raising the limit via set_target_highest_slotid wakes both waiters.
        s.set_target_highest_slotid(3);
        assert_eq!(count.0.load(Ordering::Relaxed), 2);
        assert!(matches!(w1.as_mut().poll(&mut cx), Poll::Ready(_)));
        assert!(matches!(w2.as_mut().poll(&mut cx), Poll::Ready(_)));
        s.release_unsent(a);
        s.release_unsent(b);
    }
}
