//! Running the calls of a tree walk ahead of where the walk has got to.
//!
//! A command that lists one directory, waits for the reply and only then
//! lists the next is bound by the round trip, not by the server: at 10 ms
//! each, a thousand directories take ten seconds. [`Ahead`] keeps several
//! jobs in flight and still hands each result over at the point the walk
//! reaches it, so what a command prints does not depend on how its calls
//! happened to overlap.

use std::collections::BTreeMap;
use std::future::poll_fn;
use std::pin::Pin;
use std::task::{Context, Poll};

use super::ops::{ShellEntry, ShellFileType, ShellHandle, ShellOps};

/// Where a job sits in a depth-first walk: the index of each entry on the
/// way down from the root. Compared as sequences, positions sort in
/// depth-first order -- a directory, everything below it, then its next
/// sibling.
pub(crate) type Position = Vec<u32>;

/// One piece of a walk's work, not yet finished.
pub(crate) type Job<'a, T> = Pin<Box<dyn Future<Output = Step<'a, T>> + Send + 'a>>;

/// What a finished job found and the jobs that follow from it: for a
/// directory listing, one for each entry that needs a call of its own.
pub(crate) struct Step<'a, T> {
    pub(crate) value: T,
    pub(crate) next: Vec<(Position, Job<'a, T>)>,
}

impl<T> Step<'_, T> {
    /// A result nothing follows from.
    pub(crate) const fn leaf(value: T) -> Self {
        Self { value, next: Vec::new() }
    }
}

/// Jobs that run several at a time, earliest position first.
///
/// A finished job's followers are queued the moment it finishes, not when
/// the walk gets to it, so the calls in flight are always the next ones the
/// walk will need, whatever the shape of the tree.
///
/// Every job in flight is polled whenever the task wakes. That keeps each
/// call moving while the walk waits on another: a call left unpolled would
/// run into its deadline with the reply sitting unread.
pub(crate) struct Ahead<'a, T> {
    /// Most jobs in flight.
    depth: usize,
    /// Most results kept for a walk that has not reached them yet, counting
    /// the jobs in flight. Past it only the job being waited for may start.
    hold: usize,
    waiting: BTreeMap<Position, Job<'a, T>>,
    running: Vec<(Position, Job<'a, T>)>,
    done: BTreeMap<Position, T>,
}

impl<'a, T> Ahead<'a, T> {
    /// Up to `depth` jobs in flight, and up to `hold` results kept ahead of
    /// the walk.
    pub(crate) fn new(depth: usize, hold: usize) -> Self {
        Self { depth: depth.max(1), hold: hold.max(1), waiting: BTreeMap::new(), running: Vec::new(), done: BTreeMap::new() }
    }

    /// Queue `job` at position `at`.
    pub(crate) fn push(&mut self, at: Position, job: Job<'a, T>) {
        drop(self.waiting.insert(at, job));
    }

    /// The result of the job at `at`, once it has finished; `None` if no
    /// such job is queued. Other jobs run meanwhile.
    pub(crate) async fn take(&mut self, at: &Position) -> Option<T> {
        poll_fn(|cx| {
            self.advance(cx, Some(at));
            if let Some(value) = self.done.remove(at) {
                return Poll::Ready(Some(value));
            }
            let queued = self.waiting.contains_key(at) || self.running.iter().any(|(running, _)| running == at);
            if queued { Poll::Pending } else { Poll::Ready(None) }
        })
        .await
    }

    /// The result of whichever job finishes next, in no particular order;
    /// `None` once nothing is left.
    pub(crate) async fn any(&mut self) -> Option<(Position, T)> {
        poll_fn(|cx| {
            self.advance(cx, None);
            if let Some(found) = self.done.pop_first() {
                return Poll::Ready(Some(found));
            }
            if self.running.is_empty() && self.waiting.is_empty() { Poll::Ready(None) } else { Poll::Pending }
        })
        .await
    }

    /// Run `work` to its end, keeping the jobs in flight moving meanwhile.
    pub(crate) async fn alongside<R>(&mut self, work: impl Future<Output = R>) -> R {
        let mut work = std::pin::pin!(work);
        poll_fn(|cx| {
            self.advance(cx, None);
            work.as_mut().poll(cx)
        })
        .await
    }

    /// Let the jobs in flight finish and forget the rest.
    ///
    /// Dropping a call mid-flight would make the pool discard its connection
    /// (the stream is out of step), so a walk that ends early waits instead.
    pub(crate) async fn settle(&mut self) {
        self.waiting.clear();
        self.done.clear();
        poll_fn(|cx| {
            self.running.retain_mut(|(_, job)| job.as_mut().poll(cx).is_pending());
            if self.running.is_empty() { Poll::Ready(()) } else { Poll::Pending }
        })
        .await;
    }

    /// Start what may start and poll everything in flight, until nothing
    /// more finishes without waiting.
    fn advance(&mut self, cx: &mut Context<'_>, wanted: Option<&Position>) {
        loop {
            self.start(wanted);
            let mut finished = Vec::new();
            self.running.retain_mut(|(at, job)| match job.as_mut().poll(cx) {
                Poll::Ready(step) => {
                    finished.push((std::mem::take(at), step));
                    false
                },
                Poll::Pending => true,
            });
            if finished.is_empty() {
                return;
            }
            for (at, step) in finished {
                drop(self.done.insert(at, step.value));
                self.waiting.extend(step.next);
            }
        }
    }

    /// Move waiting jobs into flight, earliest position first.
    fn start(&mut self, wanted: Option<&Position>) {
        while self.running.len() < self.depth {
            let Some(first) = self.waiting.first_key_value().map(|(at, _)| at) else { return };
            let room = self.running.len().saturating_add(self.done.len()) < self.hold;
            // The job being waited for starts whatever is held: nothing held
            // can be handed over before it.
            if !room && wanted.is_none_or(|wanted| first > wanted) {
                return;
            }
            if let Some(next) = self.waiting.pop_first() {
                self.running.push(next);
            }
        }
    }
}

/// How deep a walk follows a tree. A server names every directory, so one
/// that lists a directory inside itself would otherwise be followed for
/// ever; no path a real file system holds is this deep.
pub(crate) const MAX_WALK_DEPTH: usize = 4096;

/// A directory as a walk sees it.
pub(crate) struct Listed {
    pub(crate) entries: Vec<ShellEntry>,
    /// For each entry, whether the walk goes into it: a job is queued at its
    /// position.
    pub(crate) below: Vec<bool>,
}

/// A directory listing, or why there is none.
pub(crate) type Listing = anyhow::Result<Listed>;

/// What a listing walk follows.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Rules {
    /// Directories this many levels below the start are not listed; the
    /// start itself is level 0.
    pub(crate) max_depth: usize,
    /// Ask for the type of an entry that came without attributes, so a
    /// directory the listing identity could not stat is still followed.
    pub(crate) probe_untyped: bool,
}

impl Rules {
    /// The whole tree, by what the listings say.
    pub(crate) const EVERYTHING: Self = Self { max_depth: MAX_WALK_DEPTH, probe_untyped: false };
}

/// Whether `entry` is something other than the directory itself or its
/// parent.
pub(crate) fn is_child(entry: &ShellEntry) -> bool {
    entry.raw != b"." && entry.raw != b".."
}

/// The position of entry `index` of the directory at `at`; `None` past the
/// 32 bits a position holds, further than any listing is read.
pub(crate) fn child_position(at: &[u32], index: usize) -> Option<Position> {
    let index = u32::try_from(index).ok()?;
    let mut position = Vec::with_capacity(at.len().saturating_add(1));
    position.extend_from_slice(at);
    position.push(index);
    Some(position)
}

/// A job that lists `dir`, the directory at position `at`, and queues the
/// same for each directory in it that `rules` follow.
pub(crate) fn list_job<O: ShellOps>(ops: &O, dir: ShellHandle, at: Position, rules: Rules) -> Job<'_, Listing> {
    Box::pin(async move {
        let entries = match ops.list_dir(&dir).await {
            Ok(entries) => entries,
            Err(e) => return Step::leaf(Err(e)),
        };
        let deeper = at.len().saturating_add(1) < rules.max_depth;
        let mut below = Vec::with_capacity(entries.len());
        let mut next = Vec::new();
        for (index, entry) in entries.iter().enumerate() {
            let followed = match (&entry.handle, child_position(&at, index)) {
                (Some(handle), Some(position)) if deeper && is_child(entry) && is_directory(ops, entry, handle, rules).await => {
                    next.push((position.clone(), list_job(ops, handle.clone(), position, rules)));
                    true
                },
                _ => false,
            };
            below.push(followed);
        }
        Step { value: Ok(Listed { entries, below }), next }
    })
}

/// Whether `entry` is a directory, asking the server when the listing came
/// without its type and the rules say to.
async fn is_directory<O: ShellOps>(ops: &O, entry: &ShellEntry, handle: &ShellHandle, rules: Rules) -> bool {
    match &entry.info {
        Some(info) => info.file_type == ShellFileType::Directory,
        None if rules.probe_untyped => ops.getattr(handle).await.is_ok_and(|info| info.file_type == ShellFileType::Directory),
        None => false,
    }
}

/// What a walk could not read: how many, and the first of them.
#[derive(Debug, Default)]
pub(crate) struct Missed {
    pub(crate) count: usize,
    pub(crate) first: Option<String>,
}

impl Missed {
    pub(crate) fn note(&mut self, path: &str, error: &anyhow::Error) {
        self.count = self.count.saturating_add(1);
        if self.first.is_none() {
            self.first = Some(format!("{path}: {error}"));
        }
    }
}

/// One directory of a walk in progress: its listing and how far the walk has
/// got in it.
pub(crate) struct Frame<L> {
    pub(crate) listed: Listed,
    /// The next entry to visit.
    index: usize,
    /// Entries other than `.` and `..` not yet visited.
    children: usize,
    /// The directory's own position.
    at: Position,
    /// What the command keeps per directory: a path, an indent.
    label: L,
}

/// One entry of a directory, as a walk comes to it.
pub(crate) struct Visit<'f, L> {
    pub(crate) entry: &'f ShellEntry,
    /// The label of the directory the entry is in.
    pub(crate) label: &'f L,
    /// The entry's position when the walk goes into it: a job is queued
    /// there.
    pub(crate) below: Option<Position>,
    /// Whether no entry other than `.` and `..` comes after this one.
    pub(crate) last: bool,
}

impl<L> Frame<L> {
    pub(crate) fn new(listed: Listed, at: Position, label: L) -> Self {
        let children = listed.entries.iter().filter(|entry| is_child(entry)).count();
        Self { listed, index: 0, children, at, label }
    }

    /// The next entry of the directory, `.` and `..` left out.
    pub(crate) fn step(&mut self) -> Option<Visit<'_, L>> {
        loop {
            let index = self.index;
            let entry = self.listed.entries.get(index)?;
            self.index = index.saturating_add(1);
            if !is_child(entry) {
                continue;
            }
            self.children = self.children.saturating_sub(1);
            let below = self.listed.below.get(index).copied().unwrap_or(false);
            let below = if below { child_position(&self.at, index) } else { None };
            return Some(Visit { entry, label: &self.label, below, last: self.children == 0 });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    /// A job that takes `millis`, tracks how many run at once, and is
    /// followed by `next`.
    fn job<'a>(value: u32, millis: u64, running: &'a AtomicUsize, peak: &'a AtomicUsize, next: Vec<(Position, Job<'a, u32>)>) -> Job<'a, u32> {
        Box::pin(async move {
            let now = running.fetch_add(1, Ordering::SeqCst) + 1;
            let _ = peak.fetch_max(now, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(millis)).await;
            let _ = running.fetch_sub(1, Ordering::SeqCst);
            Step { value, next }
        })
    }

    #[tokio::test(start_paused = true)]
    async fn results_come_in_the_order_asked_whatever_finishes_first() {
        let (running, peak) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let mut ahead = Ahead::new(4, 16);
        // The first job is the slowest.
        for (index, millis) in [40u64, 10, 30, 20].into_iter().enumerate() {
            let index = u32::try_from(index).unwrap();
            ahead.push(vec![index], job(index, millis, &running, &peak, Vec::new()));
        }
        let started = tokio::time::Instant::now();
        let mut seen = Vec::new();
        for index in 0..4u32 {
            seen.push(ahead.take(&vec![index]).await);
        }
        assert_eq!(seen, [Some(0), Some(1), Some(2), Some(3)]);
        assert_eq!(peak.load(Ordering::SeqCst), 4, "all four ran at once");
        assert_eq!(started.elapsed(), Duration::from_millis(40), "the time of the slowest, not of the sum");
    }

    #[tokio::test(start_paused = true)]
    async fn no_more_than_the_depth_run_at_once() {
        let (running, peak) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let mut ahead = Ahead::new(3, 64);
        for index in 0..10u32 {
            ahead.push(vec![index], job(index, 5, &running, &peak, Vec::new()));
        }
        for index in 0..10u32 {
            assert_eq!(ahead.take(&vec![index]).await, Some(index));
        }
        assert_eq!(peak.load(Ordering::SeqCst), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn followers_start_when_their_parent_finishes_and_go_first() {
        let order = Arc::new(std::sync::Mutex::new(Vec::new()));
        let noting = |name: &'static str, millis: u64, next: Vec<(Position, Job<'static, &'static str>)>| -> Job<'static, &'static str> {
            let order = Arc::clone(&order);
            Box::pin(async move {
                order.lock().unwrap().push(name);
                tokio::time::sleep(Duration::from_millis(millis)).await;
                Step { value: name, next }
            })
        };
        // One job in flight: the order they start in is the order of their
        // positions, and [0]'s followers come before [1].
        let mut ahead = Ahead::new(1, 64);
        let below = vec![(vec![0, 0], noting("0/0", 1, Vec::new())), (vec![0, 1], noting("0/1", 1, Vec::new()))];
        ahead.push(vec![0], noting("0", 1, below));
        ahead.push(vec![1], noting("1", 1, Vec::new()));
        assert_eq!(ahead.take(&vec![0]).await, Some("0"));
        assert_eq!(ahead.take(&vec![0, 0]).await, Some("0/0"));
        assert_eq!(ahead.take(&vec![0, 1]).await, Some("0/1"));
        assert_eq!(ahead.take(&vec![1]).await, Some("1"));
        assert_eq!(*order.lock().unwrap(), ["0", "0/0", "0/1", "1"]);
    }

    #[tokio::test(start_paused = true)]
    async fn results_held_ahead_of_the_walk_are_bounded() {
        let (running, peak) = (AtomicUsize::new(0), AtomicUsize::new(0));
        // Eight may run, but only four results may be held: with the first
        // job slow, the rest must not all finish ahead of it.
        let mut ahead = Ahead::new(8, 4);
        ahead.push(vec![0], job(0, 100, &running, &peak, Vec::new()));
        for index in 1..40u32 {
            ahead.push(vec![index], job(index, 1, &running, &peak, Vec::new()));
        }
        assert_eq!(ahead.take(&vec![0]).await, Some(0));
        assert!(ahead.done.len() <= 4, "{} results held", ahead.done.len());
        assert!(peak.load(Ordering::SeqCst) <= 4);
        for index in 1..40u32 {
            assert_eq!(ahead.take(&vec![index]).await, Some(index));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_job_waited_for_starts_even_when_the_hold_is_full() {
        let (running, peak) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let mut ahead = Ahead::new(2, 2);
        // Take a later job first: the two earlier ones fill the hold.
        for index in 0..3u32 {
            ahead.push(vec![index], job(index, 1, &running, &peak, Vec::new()));
        }
        assert_eq!(ahead.take(&vec![2]).await, Some(2));
        assert_eq!(ahead.take(&vec![0]).await, Some(0));
        assert_eq!(ahead.take(&vec![1]).await, Some(1));
        assert_eq!(ahead.take(&vec![7]).await, None, "nothing is queued there");
    }

    #[tokio::test(start_paused = true)]
    async fn any_hands_back_everything_in_whatever_order() {
        let (running, peak) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let mut ahead = Ahead::new(4, usize::MAX);
        let below = vec![(vec![0, 0], job(10, 1, &running, &peak, Vec::new()))];
        ahead.push(vec![0], job(0, 5, &running, &peak, below));
        ahead.push(vec![1], job(1, 1, &running, &peak, Vec::new()));
        let mut seen = Vec::new();
        while let Some((_, value)) = ahead.any().await {
            seen.push(value);
        }
        assert_eq!(seen, [1, 0, 10]);
    }

    #[tokio::test(start_paused = true)]
    async fn jobs_keep_moving_alongside_other_work() {
        let (running, peak) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let mut ahead = Ahead::new(2, 8);
        ahead.push(vec![0], job(0, 10, &running, &peak, Vec::new()));
        let started = tokio::time::Instant::now();
        ahead.alongside(tokio::time::sleep(Duration::from_millis(50))).await;
        // The job finished during the other work, so taking it costs nothing.
        assert_eq!(ahead.take(&vec![0]).await, Some(0));
        assert_eq!(started.elapsed(), Duration::from_millis(50));
    }

    #[tokio::test(start_paused = true)]
    async fn settle_finishes_what_is_in_flight_and_drops_the_rest() {
        let (running, peak) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let mut ahead = Ahead::new(2, 8);
        for index in 0..5u32 {
            ahead.push(vec![index], job(index, 5, &running, &peak, Vec::new()));
        }
        ahead.alongside(tokio::time::sleep(Duration::from_millis(1))).await;
        ahead.settle().await;
        assert_eq!(running.load(Ordering::SeqCst), 0, "nothing was dropped mid-flight");
        assert_eq!(ahead.any().await, None);
    }

    #[test]
    fn positions_sort_depth_first() {
        let mut positions = vec![vec![1], vec![0, 1], vec![0], vec![0, 0, 5], vec![0, 0]];
        positions.sort();
        assert_eq!(positions, [vec![0], vec![0, 0], vec![0, 0, 5], vec![0, 1], vec![1]]);
        assert_eq!(child_position(&[3], 4), Some(vec![3, 4]));
    }
}
