//! Per-file open and lock state tracking.
//!
//! After a successful OPEN, the server returns a stateid that the client must
//! present on subsequent READ, WRITE, SETATTR, and CLOSE calls for that file.
//! This module holds the bookkeeping for those stateids and for byte-range
//! locks acquired via LOCK.

use crate::wire::{ChangeInfo4, CompoundRes, LockOwner4, LockType4, OPEN4_RESULT_LOCKTYPE_POSIX, OPEN4_RESULT_MAY_NOTIFY_LOCK, OPEN4_RESULT_NO_OPEN_STATEID, OPEN4_RESULT_PRESERVE_UNLINKED, OpenDelegation4, Stateid4};

/// The seqid that follows `seqid`. Past `u32::MAX` the next value is one,
/// not zero (RFC 7530 sec. 9.1.3).
pub(crate) const fn next_seqid_after(seqid: u32) -> u32 {
    if seqid == u32::MAX { 1 } else { seqid + 1 }
}

/// State for an opened file (OPEN result + subsequent mutations).
#[derive(Debug, Clone)]
pub struct OpenState {
    /// Open stateid from the OPEN response (or updated by `OPEN_DOWNGRADE/CLOSE`).
    ///
    /// When `OPEN4_RESULT_NO_OPEN_STATEID` is set in [`rflags`](Self::rflags)
    /// (RFC 9754 sec. 4.1), the server issued no open stateid and only
    /// [`delegation`](Self::delegation) carries an active stateid.
    pub stateid: Stateid4,
    /// File handle obtained from GETFH after OPEN.
    pub fh: Vec<u8>,
    /// Share access mode this file was opened with (RFC 7530 S16.16.2).
    pub share_access: u32,
    /// Share deny mode (RFC 7530 S16.16.2).
    pub share_deny: u32,
    /// Result flags (`OPEN4_RESULT_*`, RFC 7530 sec. 16.16, RFC 8881
    /// sec. 18.16, RFC 9754 sec. 4).
    pub rflags: u32,
    /// Directory change info from the OPEN reply (`cinfo`).
    pub cinfo: ChangeInfo4,
    /// Bitmap of attributes applied when OPEN created the file (`attrset`).
    pub attrset: Vec<u32>,
    /// Delegation granted by the server, if any.
    pub delegation: OpenDelegation4,
    /// Whether `OPEN_CONFIRM` has been sent for this open-owner (RFC 7530 S16.18).
    pub confirmed: bool,
}

impl OpenState {
    /// The open stateid for use in READ/WRITE/SETATTR/CLOSE.
    #[must_use]
    pub fn stateid(&self) -> Stateid4 {
        self.stateid
    }

    /// The file handle.
    #[must_use]
    pub fn fh(&self) -> &[u8] {
        &self.fh
    }

    /// True when the server returned an open stateid (false when
    /// `OPEN4_RESULT_NO_OPEN_STATEID` is set under RFC 9754 sec. 4.1).
    #[must_use]
    pub const fn has_open_stateid(&self) -> bool {
        self.rflags & OPEN4_RESULT_NO_OPEN_STATEID == 0
    }

    /// The preferred stateid for I/O on this file: the delegation stateid if
    /// one was granted (RFC 7530 sec. 9.1.4.5, mandatory under RFC 9754
    /// `OPEN_XOR_DELEGATION`), otherwise the open stateid.
    #[must_use]
    pub const fn io_stateid(&self) -> Stateid4 {
        match self.delegation.stateid() {
            Some(dsid) => dsid,
            None => self.stateid,
        }
    }

    /// The open stateid when one exists, falling back to the delegation
    /// stateid when `OPEN4_RESULT_NO_OPEN_STATEID` was returned.
    #[must_use]
    pub(crate) const fn active_open_or_deleg_stateid(&self) -> Stateid4 {
        if self.has_open_stateid() { self.stateid } else { self.io_stateid() }
    }

    /// Whether the server uses POSIX byte-range lock semantics
    /// (`OPEN4_RESULT_LOCKTYPE_POSIX`).
    #[must_use]
    pub const fn is_posix_lock(&self) -> bool {
        self.rflags & OPEN4_RESULT_LOCKTYPE_POSIX != 0
    }

    /// Whether the server preserves an open file after it is unlinked
    /// (`OPEN4_RESULT_PRESERVE_UNLINKED`, RFC 8881 sec. 18.16.3).
    #[must_use]
    pub const fn preserves_unlinked(&self) -> bool {
        self.rflags & OPEN4_RESULT_PRESERVE_UNLINKED != 0
    }

    /// Whether the server may send `CB_NOTIFY_LOCK` for denied locks on this
    /// file (`OPEN4_RESULT_MAY_NOTIFY_LOCK`, RFC 8881 sec. 18.16.3).
    #[must_use]
    pub const fn may_notify_lock(&self) -> bool {
        self.rflags & OPEN4_RESULT_MAY_NOTIFY_LOCK != 0
    }

    /// Whether the server granted an RFC 9754 delegation with delegated
    /// timestamps (`ReadAttrsDeleg` or `WriteAttrsDeleg`).
    #[must_use]
    pub const fn has_delegated_timestamps(&self) -> bool {
        matches!(self.delegation, OpenDelegation4::ReadAttrsDeleg(_) | OpenDelegation4::WriteAttrsDeleg(_))
    }
}

/// State for a byte-range lock (RFC 7530 S16.10).
#[derive(Debug, Clone)]
pub struct LockState {
    /// Lock stateid from the LOCK response.
    pub lock_stateid: Stateid4,
    /// Lock owner.
    pub lock_owner: LockOwner4,
    /// Seqid to send on this lock-owner's next LOCK or LOCKU.
    ///
    /// A lock-owner has a sequence of its own, separate from the open-owner's
    /// (RFC 7530 sec. 9.1.7). The LOCK that creates the lock-owner starts it
    /// with [`LockState::INITIAL_SEQID`]; each later operation advances it per
    /// [`record_outcome`](Self::record_outcome).
    pub seqid: u32,
    /// Active lock ranges.
    pub ranges: Vec<LockRange>,
}

/// Exclusive upper bound (`1 << 64` represents "to EOF" / `NFS4_UINT64_MAX`,
/// RFC 7530 sec. 16.10.4).
const RANGE_EOF: u128 = (u64::MAX as u128) + 1;

const fn range_end(offset: u64, length: u64) -> u128 {
    if length == u64::MAX {
        RANGE_EOF
    } else {
        let sum = (offset as u128) + (length as u128);
        if sum > RANGE_EOF { RANGE_EOF } else { sum }
    }
}

fn range_from_bounds(start: u128, end: u128, locktype: LockType4) -> Option<LockRange> {
    if end <= start {
        return None;
    }
    let offset = u64::try_from(start).ok()?;
    let length = if end >= RANGE_EOF { u64::MAX } else { u64::try_from(end - start).ok()? };
    Some(LockRange { offset, length, locktype })
}

impl LockState {
    /// The `lock_seqid` sent in the LOCK that creates a lock-owner.
    ///
    /// Any value is accepted for a lock-owner the server has not seen
    /// (RFC 7530 sec. 16.10.5).
    pub const INITIAL_SEQID: u32 = 1;

    /// Advance the lock-owner sequence if the LOCK or LOCKU at `op_index` of
    /// `res` consumed its seqid (see [`CompoundRes::seqid_consumed`]).
    pub fn record_outcome(&mut self, res: &CompoundRes, op_index: usize) {
        if res.seqid_consumed(op_index) {
            self.seqid = next_seqid_after(self.seqid);
        }
    }

    /// Record a newly locked byte range, splitting/replacing any overlapped
    /// ranges (including lock upgrades/downgrades) and coalescing adjacent
    /// ranges of the same `locktype` (RFC 7530 sec. 16.10.4).
    pub fn add_range(&mut self, offset: u64, length: u64, locktype: LockType4) {
        if length == 0 {
            return;
        }
        self.remove_range(offset, length);
        self.ranges.push(LockRange { offset, length, locktype });
        self.ranges.sort_by_key(|r| r.offset);
        let mut merged: Vec<LockRange> = Vec::with_capacity(self.ranges.len());
        for r in self.ranges.drain(..) {
            if let Some(last) = merged.last_mut()
                && last.locktype == r.locktype
            {
                let last_end = range_end(last.offset, last.length);
                let r_start = u128::from(r.offset);
                if r_start <= last_end {
                    let combined_end = last_end.max(range_end(r.offset, r.length));
                    if let Some(updated) = range_from_bounds(u128::from(last.offset), combined_end, last.locktype) {
                        *last = updated;
                        continue;
                    }
                }
            }
            merged.push(r);
        }
        self.ranges = merged;
    }

    /// Remove `[offset, offset + length)` from the tracked lock ranges,
    /// trimming or splitting any partially unlocked ranges (RFC 7530
    /// sec. 16.12.4).
    pub fn remove_range(&mut self, offset: u64, length: u64) {
        if length == 0 {
            return;
        }
        let cut_start = u128::from(offset);
        let cut_end = range_end(offset, length);
        let mut updated = Vec::with_capacity(self.ranges.len());
        for r in self.ranges.drain(..) {
            let r_start = u128::from(r.offset);
            let r_end = range_end(r.offset, r.length);
            if r_end <= cut_start || cut_end <= r_start {
                updated.push(r);
                continue;
            }
            if r_start < cut_start
                && let Some(left) = range_from_bounds(r_start, cut_start, r.locktype)
            {
                updated.push(left);
            }
            if cut_end < r_end
                && let Some(right) = range_from_bounds(cut_end, r_end, r.locktype)
            {
                updated.push(right);
            }
        }
        self.ranges = updated;
    }
}

/// A single byte-range lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockRange {
    /// Starting offset.
    pub offset: u64,
    /// Length (`u64::MAX` means entire file, RFC 7530 S16.10.4).
    pub length: u64,
    /// Lock type.
    pub locktype: LockType4,
}

impl LockRange {
    /// Whether this range extends through the end of the file (`u64::MAX`).
    #[must_use]
    pub const fn is_to_eof(&self) -> bool {
        self.length == u64::MAX
    }

    /// Exclusive end offset, or `None` if the range extends to EOF or exceeds
    /// `u64::MAX`.
    #[must_use]
    pub const fn end(&self) -> Option<u64> {
        if self.is_to_eof() { None } else { self.offset.checked_add(self.length) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::NFS4_OTHER_SIZE;

    #[test]
    fn seqid_wraps_to_one_not_zero() {
        assert_eq!(next_seqid_after(1), 2);
        assert_eq!(next_seqid_after(u32::MAX - 1), u32::MAX);
        assert_eq!(next_seqid_after(u32::MAX), 1);
    }

    #[test]
    fn open_state_accessors() {
        let state = OpenState { stateid: Stateid4 { seqid: 1, other: [0xAA; NFS4_OTHER_SIZE] }, fh: vec![0x01, 0x02, 0x03], share_access: 1, share_deny: 0, rflags: 0, cinfo: ChangeInfo4::default(), attrset: Vec::new(), delegation: OpenDelegation4::None, confirmed: false };

        assert_eq!(state.stateid().seqid, 1);
        assert_eq!(state.stateid().other, [0xAA; NFS4_OTHER_SIZE]);
        assert_eq!(state.fh(), &[0x01, 0x02, 0x03]);
        assert_eq!(state.share_access, 1);
        assert_eq!(state.share_deny, 0);
        assert!(!state.confirmed);
    }

    #[test]
    fn lock_state_empty_ranges() {
        let state = LockState { lock_stateid: Stateid4::ANONYMOUS, lock_owner: LockOwner4 { clientid: 42, owner: vec![0x01] }, seqid: LockState::INITIAL_SEQID, ranges: vec![] };

        assert_eq!(state.lock_stateid, Stateid4::ANONYMOUS);
        assert_eq!(state.lock_owner.clientid, 42);
        assert_eq!(state.ranges, []);
    }

    #[test]
    fn lock_range_whole_file() {
        let range = LockRange { offset: 0, length: u64::MAX, locktype: LockType4::WriteLt };

        assert_eq!(range.offset, 0);
        assert_eq!(range.length, u64::MAX);
        assert!(range.is_to_eof());
        assert_eq!(range.end(), None);
    }

    #[test]
    fn lock_state_splits_trims_upgrades_and_coalesces_ranges() {
        let mut state = LockState { lock_stateid: Stateid4::ANONYMOUS, lock_owner: LockOwner4 { clientid: 1, owner: vec![1] }, seqid: 1, ranges: vec![] };
        state.add_range(0, 100, LockType4::WriteLt);
        // Punch a middle hole: splits into [0, 30) and [60, 100).
        state.remove_range(30, 30);
        assert_eq!(state.ranges, [LockRange { offset: 0, length: 30, locktype: LockType4::WriteLt }, LockRange { offset: 60, length: 40, locktype: LockType4::WriteLt }]);

        // Downgrade [20, 70) to ReadLt: trims both WriteLt ends and fills gap.
        state.add_range(20, 50, LockType4::ReadLt);
        assert_eq!(state.ranges, [LockRange { offset: 0, length: 20, locktype: LockType4::WriteLt }, LockRange { offset: 20, length: 50, locktype: LockType4::ReadLt }, LockRange { offset: 70, length: 30, locktype: LockType4::WriteLt },]);

        // Adjacent WriteLt coalesces with [70, 100) into [70, 150).
        state.add_range(100, 50, LockType4::WriteLt);
        assert_eq!(state.ranges[2], LockRange { offset: 70, length: 80, locktype: LockType4::WriteLt });

        // Whole-file unlock from offset 10 leaves only [0, 10).
        state.remove_range(10, u64::MAX);
        assert_eq!(state.ranges, [LockRange { offset: 0, length: 10, locktype: LockType4::WriteLt }]);
    }

    #[test]
    fn open_state_rfc9754_and_rflags_helpers() {
        use crate::wire::{NfsAce4, OPEN4_RESULT_LOCKTYPE_POSIX, OPEN4_RESULT_MAY_NOTIFY_LOCK, OPEN4_RESULT_NO_OPEN_STATEID, OPEN4_RESULT_PRESERVE_UNLINKED, ReadDelegation4};
        let dsid = Stateid4 { seqid: 2, other: [0xBB; 12] };
        let state = OpenState {
            stateid: Stateid4::ANONYMOUS,
            fh: vec![1],
            share_access: 1,
            share_deny: 0,
            rflags: OPEN4_RESULT_NO_OPEN_STATEID | OPEN4_RESULT_LOCKTYPE_POSIX | OPEN4_RESULT_PRESERVE_UNLINKED | OPEN4_RESULT_MAY_NOTIFY_LOCK,
            cinfo: ChangeInfo4::default(),
            attrset: vec![],
            delegation: OpenDelegation4::ReadAttrsDeleg(ReadDelegation4 { stateid: dsid, recall: false, permissions: NfsAce4 { ace_type: 0, flag: 0, access_mask: 0, who: String::new() } }),
            confirmed: true,
        };
        assert!(!state.has_open_stateid());
        assert_eq!(state.io_stateid(), dsid);
        assert_eq!(state.active_open_or_deleg_stateid(), dsid);
        assert!(state.is_posix_lock() && state.preserves_unlinked() && state.may_notify_lock() && state.has_delegated_timestamps());
    }
}
