//! `grep`: searching remote files as they are read.
//!
//! A file is searched piece by piece as its READs arrive, so memory does
//! not grow with the file, and one that starts like a binary is given up
//! after its first reply instead of being read to the end. In a directory
//! the first reply of each of the next files is fetched ahead of the search
//! (`shell::walk`), which is the whole of most files; matches are still
//! printed in the order the files are listed.

use std::fmt::Write as _;

use colored::Colorize as _;
use indicatif::ProgressBar;
use memchr::{memchr, memchr_iter, memmem, memrchr};
use tokio::sync::mpsc;

use super::ops::{ReadReply, ShellFileType, ShellHandle, ShellOps};
use super::transfer;
use super::walk::{Ahead, Frame, Job, Listed, MAX_WALK_DEPTH, Missed, Position, Step, child_position, is_child};

/// What to look for and how to print it.
#[derive(Debug, Clone)]
pub(crate) struct Query {
    /// The pattern's bytes, in lower case when `fold` is set.
    needle: Vec<u8>,
    /// Match ASCII letters whatever their case (`-i`).
    fold: bool,
    /// Print each match's line number (`-n`).
    numbers: bool,
    /// Go into directories (`-r`).
    pub(crate) recursive: bool,
}

impl Query {
    pub(crate) fn new(pattern: &str, fold: bool, numbers: bool, recursive: bool) -> Self {
        let needle = if fold { pattern.to_ascii_lowercase().into_bytes() } else { pattern.as_bytes().to_vec() };
        Self { needle, fold, numbers, recursive }
    }
}

/// How many leading bytes decide whether a file is text.
const BINARY_PROBE: usize = 512;

/// Whether `data`, the start of a file, looks like a binary: a NUL in its
/// first [`BINARY_PROBE`] bytes.
fn is_binary(data: &[u8]) -> bool {
    data.get(..data.len().min(BINARY_PROBE)).is_some_and(|prefix| prefix.contains(&0))
}

/// The longest line searched. A file with no line break for this long is
/// reported as not searched instead of being gathered whole into memory.
const MAX_LINE: usize = 256 * 1024 * 1024;

/// Finds the lines of a stream that hold a pattern.
///
/// Fed the stream in pieces of any size: a line cut by the end of a piece is
/// kept until the rest of it arrives.
struct LineSearch {
    finder: memmem::Finder<'static>,
    fold: bool,
    /// Whether line numbers are wanted; counting them is a pass over the
    /// data that is skipped otherwise.
    numbered: bool,
    /// The start of a line whose end has not arrived yet.
    carry: Vec<u8>,
    /// Complete lines seen so far.
    lines: u64,
}

impl LineSearch {
    fn new(query: &Query) -> Self {
        Self { finder: memmem::Finder::new(&query.needle).into_owned(), fold: query.fold, numbered: query.numbers, carry: Vec::new(), lines: 0 }
    }

    /// Search the next piece of the stream, calling `hit` with the number
    /// and the bytes of each matching line that is now complete.
    fn feed(&mut self, data: &[u8], hit: &mut impl FnMut(u64, &[u8])) {
        let mut rest = data;
        if !self.carry.is_empty() {
            let Some((head, tail)) = memchr(b'\n', rest).and_then(|at| rest.split_at_checked(at.saturating_add(1))) else {
                self.carry.extend_from_slice(rest);
                return;
            };
            self.carry.extend_from_slice(head);
            let line = std::mem::take(&mut self.carry);
            self.search(&line, hit);
            rest = tail;
        }
        match memrchr(b'\n', rest).and_then(|at| rest.split_at_checked(at.saturating_add(1))) {
            Some((lines, tail)) => {
                self.search(lines, hit);
                self.carry.extend_from_slice(tail);
            },
            None => self.carry.extend_from_slice(rest),
        }
    }

    /// The stream has ended: what is left is its last line.
    fn finish(&mut self, hit: &mut impl FnMut(u64, &[u8])) {
        let last = std::mem::take(&mut self.carry);
        if !last.is_empty() {
            self.search(&last, hit);
        }
    }

    /// Bytes of an unfinished line being kept.
    const fn carried(&self) -> usize {
        self.carry.len()
    }

    /// Search `block`, which starts at the start of a line and holds whole
    /// lines only.
    fn search(&mut self, block: &[u8], hit: &mut impl FnMut(u64, &[u8])) {
        let folded;
        let haystack = if self.fold {
            folded = block.to_ascii_lowercase();
            folded.as_slice()
        } else {
            block
        };
        // `from` is where the search resumes; lines before `counted` are
        // already in `self.lines`.
        let (mut from, mut counted) = (0usize, 0usize);
        while from < block.len() {
            let Some(found) = haystack.get(from..).and_then(|rest| self.finder.find(rest)) else { break };
            let at = from.saturating_add(found);
            let start = block.get(..at).and_then(|before| memrchr(b'\n', before)).map_or(0, |newline| newline.saturating_add(1));
            let newline = block.get(at..).and_then(|after| memchr(b'\n', after)).map(|offset| at.saturating_add(offset));
            let end = newline.unwrap_or(block.len());
            if self.numbered {
                self.lines = self.lines.saturating_add(count_lines(block.get(counted..start).unwrap_or_default()));
                counted = start;
            }
            let mut line = block.get(start..end).unwrap_or_default();
            // A line ends at LF or CR LF; a CR with no LF after it is part
            // of the line.
            if newline.is_some()
                && let Some(without) = line.strip_suffix(b"\r")
            {
                line = without;
            }
            hit(self.lines.saturating_add(1), line);
            // One report per line, however many times the pattern is in it.
            from = end.saturating_add(1);
        }
        if self.numbered {
            self.lines = self.lines.saturating_add(count_lines(block.get(counted..).unwrap_or_default()));
        }
    }
}

fn count_lines(data: &[u8]) -> u64 {
    memchr_iter(b'\n', data).count() as u64
}

/// One matching line as `grep` prints it.
fn write_match(out: &mut String, path: &str, query: &Query, number: u64, line: &[u8]) {
    let text = String::from_utf8_lossy(line);
    // Writing to a String cannot fail.
    let _ = if query.numbers { writeln!(out, "{}:{}:{}", path.cyan(), number.to_string().green(), text) } else { writeln!(out, "{}:{}", path.cyan(), text) };
}

/// What the first READ of a file showed.
pub(crate) enum Head {
    /// It could not be read.
    Failed(anyhow::Error),
    /// It starts like a binary and is not searched.
    Binary,
    /// That reply was the whole file; these are its matching lines, ready
    /// to print.
    Lines(String),
    /// More follows that reply.
    More(ReadReply),
}

/// The result of one job of a `grep` walk.
pub(crate) enum Found {
    Dir(anyhow::Result<Listed>),
    File(Head),
}

/// Everything one search shares.
struct Search<'a, O> {
    ops: &'a O,
    query: &'a Query,
    /// The READ size.
    chunk: u32,
    /// Calls in flight across the whole search.
    budget: &'a transfer::Budget,
    /// Where matching lines go.
    emit: Emit<'a>,
}

/// Takes the lines a search prints, whole lines at a time.
pub(crate) type Emit<'a> = &'a (dyn Fn(&str) + Send + Sync);

/// A job that reads the start of the file `fh`, shown as `path`, and
/// searches it if that is all of it.
fn file_job<'a, O: ShellOps>(search: &'a Search<'a, O>, fh: ShellHandle, path: String) -> Job<'a, Found> {
    Box::pin(async move {
        let head = match transfer::limited(search.budget, search.ops.read_at(&fh, 0, search.chunk)).await {
            Err(e) => Head::Failed(e),
            Ok(first) if is_binary(&first.data) => Head::Binary,
            Ok(first) if first.eof || first.data.is_empty() => {
                let mut out = String::new();
                let mut lines = LineSearch::new(search.query);
                let mut hit = |number: u64, line: &[u8]| write_match(&mut out, &path, search.query, number, line);
                lines.feed(&first.data, &mut hit);
                lines.finish(&mut hit);
                Head::Lines(out)
            },
            Ok(first) => Head::More(first),
        };
        Step::leaf(Found::File(head))
    })
}

/// A job that lists `dir`, shown as `path`, and queues a job for each
/// regular file in it and, in a recursive search, each directory.
fn dir_job<'a, O: ShellOps>(search: &'a Search<'a, O>, dir: ShellHandle, at: Position, path: String) -> Job<'a, Found> {
    Box::pin(async move {
        let entries = match transfer::limited(search.budget, search.ops.list_dir(&dir)).await {
            Ok(entries) => entries,
            Err(e) => return Step::leaf(Found::Dir(Err(e))),
        };
        let deeper = at.len().saturating_add(1) < MAX_WALK_DEPTH;
        let mut below = Vec::with_capacity(entries.len());
        let mut next = Vec::new();
        for (index, entry) in entries.iter().enumerate() {
            let kind = entry.info.as_ref().map(|info| info.file_type);
            let job = match (&entry.handle, child_position(&at, index)) {
                (Some(fh), Some(position)) if is_child(entry) => match kind {
                    Some(ShellFileType::Regular) => Some((position, file_job(search, fh.clone(), entry_path(&path, &entry.name)))),
                    Some(ShellFileType::Directory) if search.query.recursive && deeper => Some((position.clone(), dir_job(search, fh.clone(), position, entry_path(&path, &entry.name)))),
                    _ => None,
                },
                _ => None,
            };
            below.push(job.is_some());
            next.extend(job);
        }
        Step { value: Found::Dir(Ok(Listed { entries, below })), next }
    })
}

/// The path of the entry `name` in the directory shown as `dir`.
fn entry_path(dir: &str, name: &str) -> String {
    format!("{}/{}", dir.trim_end_matches('/'), crate::output::sanitize_terminal(name))
}

/// Search the regular file `fh`, shown as `path`, printing its matching
/// lines.
pub(crate) async fn grep_file<O: ShellOps>(ops: &O, fh: &ShellHandle, size_hint: u64, path: &str, query: &Query, emit: Emit<'_>) -> anyhow::Result<()> {
    let budget = transfer::single_file_budget();
    let chunk = ops.io_sizes(fh).await.read;
    let first = transfer::limited(&budget, ops.read_at(fh, 0, chunk)).await?;
    if is_binary(&first.data) {
        return Ok(());
    }
    let search = Search { ops, query, chunk, budget: &budget, emit };
    search_stream(&search, fh, size_hint, first, path).await
}

/// Search a file from its first reply on, printing matching lines as they
/// are found.
async fn search_stream<O: ShellOps>(search: &Search<'_, O>, fh: &ShellHandle, size_hint: u64, first: ReadReply, path: &str) -> anyhow::Result<()> {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(transfer::SINK_QUEUE);
    let fetch = async move {
        let fetched = transfer::download_rest(search.ops, fh, search.chunk, first, size_hint, transfer::stream_limit(size_hint), &tx, None, search.budget).await;
        // Closing the channel ends the search below.
        drop(tx);
        fetched
    };
    let scan = async move {
        let mut lines = LineSearch::new(search.query);
        let mut out = String::new();
        while let Some(data) = rx.recv().await {
            lines.feed(&data, &mut |number, line| write_match(&mut out, path, search.query, number, line));
            flush(&mut out, search.emit);
            if lines.carried() > MAX_LINE {
                anyhow::bail!("a line longer than {MAX_LINE} bytes: not searched further");
            }
        }
        lines.finish(&mut |number, line| write_match(&mut out, path, search.query, number, line));
        flush(&mut out, search.emit);
        Ok(())
    };
    let (fetched, scanned) = tokio::join!(fetch, scan);
    // The search stopping early closes the channel and fails the fetch with
    // a vaguer message, so report the search's own error first.
    scanned?;
    let _ = fetched?;
    Ok(())
}

/// Hand `out` over and clear it.
fn flush(out: &mut String, emit: Emit<'_>) {
    if !out.is_empty() {
        emit(out);
        out.clear();
    }
}

/// Results kept ahead of the search for each call in flight. Each may hold
/// one reply's worth of a file.
const HOLD_PER_CALL: usize = 2;

/// Search the files in the directory `root`, shown as `base_path`, and below
/// it when the query is recursive. Returns what could not be read.
pub(crate) async fn grep_tree<O: ShellOps>(ops: &O, root: ShellHandle, base_path: String, query: &Query, pb: &ProgressBar, emit: Emit<'_>) -> Missed {
    let depth = transfer::calls_in_flight(ops);
    let budget = transfer::Budget::new(depth);
    let search = Search { ops, query, chunk: ops.io_sizes(&root).await.read, budget: &budget, emit };
    let search = &search;
    let mut ahead = Ahead::new(depth, depth.saturating_mul(HOLD_PER_CALL));
    let mut missed = Missed::default();
    let mut stack: Vec<Frame<String>> = Vec::new();

    ahead.push(Vec::new(), dir_job(search, root, Vec::new(), base_path.clone()));
    match ahead.take(&Vec::new()).await {
        Some(Found::Dir(Ok(listed))) => stack.push(Frame::new(listed, Vec::new(), base_path)),
        Some(Found::Dir(Err(e))) => missed.note(&base_path, &e),
        Some(Found::File(_)) | None => {},
    }
    while let Some(frame) = stack.last_mut() {
        let Some(visit) = frame.step() else {
            drop(stack.pop());
            continue;
        };
        let Some(at) = visit.below else { continue };
        let path = entry_path(visit.label, &visit.entry.name);
        let (fh, size) = (visit.entry.handle.clone(), visit.entry.info.as_ref().map_or(0, |info| info.size));
        match ahead.take(&at).await {
            Some(Found::Dir(Ok(listed))) => stack.push(Frame::new(listed, at, path)),
            Some(Found::Dir(Err(e))) => missed.note(&path, &e),
            Some(Found::File(head)) => {
                pb.inc(1);
                match (head, fh) {
                    (Head::Failed(e), _) => missed.note(&path, &e),
                    (Head::Lines(mut out), _) => flush(&mut out, emit),
                    (Head::More(first), Some(fh)) => {
                        // The rest of the file is read here, where the walk
                        // has reached it, so its matches print as they are
                        // found and are never held in memory.
                        if let Err(e) = ahead.alongside(search_stream(search, &fh, size, first, &path)).await {
                            missed.note(&path, &e);
                        }
                    },
                    (Head::Binary | Head::More(_), _) => {},
                }
            },
            None => {},
        }
    }
    ahead.settle().await;
    missed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shell::fake::{FakeFs, ROOT};

    /// Every matching line of `text` when it arrives in pieces of `piece`
    /// bytes, as `number:line`.
    fn matches(text: &[u8], pattern: &str, fold: bool, piece: usize) -> Vec<String> {
        let query = Query::new(pattern, fold, true, false);
        let mut lines = LineSearch::new(&query);
        let mut seen = Vec::new();
        let mut hit = |number: u64, line: &[u8]| seen.push(format!("{number}:{}", String::from_utf8_lossy(line)));
        for part in text.chunks(piece.max(1)) {
            lines.feed(part, &mut hit);
        }
        lines.finish(&mut hit);
        seen
    }

    /// What the search printed before it was a stream: every line of the
    /// whole text that contains the pattern.
    fn reference(text: &[u8], pattern: &str, fold: bool) -> Vec<String> {
        let text = String::from_utf8_lossy(text);
        let pattern = if fold { pattern.to_ascii_lowercase() } else { pattern.to_owned() };
        text.lines().enumerate().filter(|(_, line)| if fold { line.to_ascii_lowercase().contains(&pattern) } else { line.contains(&pattern) }).map(|(index, line)| format!("{}:{line}", index + 1)).collect()
    }

    #[test]
    fn a_stream_is_searched_like_the_whole_text_however_it_is_cut() {
        let texts: [&[u8]; 6] = [b"alpha\nbeta needle\ngamma\nneedle again and needle\n", b"no newline at the end needle", b"\n\nneedle\n\n", b"crlf needle\r\nplain\r\nlast needle\r", b"NeEdLe upper\nlower needle\n", b""];
        for text in texts {
            for fold in [false, true] {
                let want = reference(text, "needle", fold);
                for piece in [1, 2, 3, 5, 7, 16, 4096] {
                    assert_eq!(matches(text, "needle", fold, piece), want, "text {:?} in pieces of {piece}, fold {fold}", String::from_utf8_lossy(text));
                }
            }
        }
    }

    #[test]
    fn a_line_cut_between_two_pieces_is_found_once() {
        // The pattern itself straddles the cut.
        let text = b"first\nthe nee";
        let rest = b"dle is here\nlast\n";
        let query = Query::new("needle", false, true, false);
        let mut lines = LineSearch::new(&query);
        let mut seen = Vec::new();
        let mut hit = |number: u64, line: &[u8]| seen.push((number, line.to_vec()));
        lines.feed(text, &mut hit);
        assert_eq!(lines.carried(), 7, "the unfinished line is kept");
        lines.feed(rest, &mut hit);
        lines.finish(&mut hit);
        assert_eq!(seen, [(2, b"the needle is here".to_vec())]);
    }

    #[test]
    fn a_line_is_reported_once_however_often_it_matches() {
        assert_eq!(matches(b"aaa aaa aaa\nb\naaa\n", "aaa", false, 4096), ["1:aaa aaa aaa", "3:aaa"]);
    }

    #[test]
    fn bytes_that_are_not_text_are_searched_and_shown_replaced() {
        assert_eq!(matches(b"caf\xe9 needle\n\xff\xfe\n", "needle", false, 3), ["1:caf\u{fffd} needle"]);
    }

    /// Run `grep` over `fs` from its root and return what it printed and
    /// what it could not read.
    async fn grep(fs: &FakeFs, query: &Query) -> (String, Missed) {
        colored::control::set_override(false);
        let printed = std::sync::Mutex::new(String::new());
        let emit = |text: &str| printed.lock().unwrap().push_str(text);
        let missed = grep_tree(fs, FakeFs::handle(ROOT), "/top".to_owned(), query, &ProgressBar::hidden(), &emit).await;
        (printed.into_inner().unwrap(), missed)
    }

    /// A tree with small files, a file of several READs, a binary and
    /// subdirectories. READs move 16 bytes.
    fn sample() -> FakeFs {
        let fs = FakeFs::new(16);
        let _ = fs.file(ROOT, "a.txt", b"needle one\n");
        let sub = fs.dir(ROOT, "sub");
        let _ = fs.file(sub, "deep.txt", b"x\nthe needle, deep\n");
        let _ = fs.file(ROOT, "big.log", b"line 1\nline 2 has the needle in it\nline 3\nneedle at the very end");
        let _ = fs.file(ROOT, "blob.bin", b"\x7fELF\0needle\n");
        let _ = fs.file(ROOT, "z.txt", b"last needle\n");
        fs
    }

    #[tokio::test(start_paused = true)]
    async fn a_tree_is_searched_in_listing_order() {
        let fs = sample();
        let (printed, missed) = grep(&fs, &Query::new("needle", false, true, true)).await;
        assert_eq!(printed, "/top/a.txt:1:needle one\n/top/sub/deep.txt:2:the needle, deep\n/top/big.log:2:line 2 has the needle in it\n/top/big.log:4:needle at the very end\n/top/z.txt:1:last needle\n");
        assert_eq!(missed.count, 0);
        assert!(fs.peak.load(std::sync::atomic::Ordering::SeqCst) > 1, "calls overlap");
    }

    #[tokio::test(start_paused = true)]
    async fn the_order_holds_when_later_files_answer_first() {
        let fs = sample();
        // The first file and the directory are the slowest to answer.
        fs.slow(1, 50);
        fs.slow(2, 80);
        let (printed, _) = grep(&fs, &Query::new("needle", false, false, true)).await;
        assert_eq!(printed, "/top/a.txt:needle one\n/top/sub/deep.txt:the needle, deep\n/top/big.log:line 2 has the needle in it\n/top/big.log:needle at the very end\n/top/z.txt:last needle\n");
    }

    #[tokio::test(start_paused = true)]
    async fn without_r_directories_are_not_gone_into() {
        let (printed, _) = grep(&sample(), &Query::new("needle", false, false, false)).await;
        assert!(!printed.contains("deep.txt"), "{printed}");
        assert!(printed.contains("/top/a.txt:needle one\n"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_binary_costs_one_read() {
        let fs = FakeFs::new(16);
        let _ = fs.file(ROOT, "blob.bin", &[b"\x7fELF\0".as_slice(), &[b'x'; 4000]].concat());
        let (printed, missed) = grep(&fs, &Query::new("x", false, false, true)).await;
        assert_eq!((printed.as_str(), missed.count), ("", 0));
        // One listing and one READ: the other 250 READs of the file are
        // never sent.
        assert_eq!(fs.calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn what_cannot_be_read_is_counted_and_the_search_goes_on() {
        let fs = sample();
        fs.refuse(1); // a.txt
        fs.refuse(2); // sub
        let (printed, missed) = grep(&fs, &Query::new("needle", false, false, true)).await;
        assert_eq!(printed, "/top/big.log:line 2 has the needle in it\n/top/big.log:needle at the very end\n/top/z.txt:last needle\n");
        assert_eq!(missed.count, 2);
        assert_eq!(missed.first.as_deref(), Some("/top/a.txt: permission denied"));
    }

    #[tokio::test(start_paused = true)]
    async fn with_a_delay_between_calls_a_search_makes_one_call_at_a_time() {
        let fs = sample().paced();
        let (printed, _) = grep(&fs, &Query::new("needle", false, false, true)).await;
        assert_eq!(printed.lines().count(), 5);
        assert_eq!(fs.peak.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn one_file_is_searched_as_a_stream() {
        colored::control::set_override(false);
        let fs = sample();
        let printed = std::sync::Mutex::new(String::new());
        let emit = |text: &str| printed.lock().unwrap().push_str(text);
        // big.log is node 4: several READs of 16 bytes.
        grep_file(&fs, &FakeFs::handle(4), 0, "big.log", &Query::new("NEEDLE", true, true, false), &emit).await.unwrap();
        assert_eq!(printed.into_inner().unwrap(), "big.log:2:line 2 has the needle in it\nbig.log:4:needle at the very end\n");
    }

    #[test]
    fn a_nul_near_the_start_marks_a_binary() {
        assert!(is_binary(b"\x7fELF\0\0"));
        assert!(!is_binary(b"plain text\n"));
        let mut late = vec![b'a'; BINARY_PROBE];
        late.push(0);
        assert!(!is_binary(&late), "only the first bytes are looked at");
        assert!(!is_binary(b""));
    }

    #[test]
    fn a_match_is_printed_with_its_path_and_number() {
        colored::control::set_override(false);
        let mut out = String::new();
        write_match(&mut out, "/etc/passwd", &Query::new("root", false, true, false), 1, b"root:x:0:0");
        write_match(&mut out, "/etc/passwd", &Query::new("root", false, false, false), 9, b"toor:x:0:0");
        assert_eq!(out, "/etc/passwd:1:root:x:0:0\n/etc/passwd:toor:x:0:0\n");
    }
}
