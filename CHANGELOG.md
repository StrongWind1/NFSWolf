# Changelog

All notable changes to nfswolf are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

The next release is 2.0.0: the breaking `nfs-v4` and `nfs-v3` library API changes listed under Changed need a major version.

### Performance

- **The shell's tree commands keep their calls in flight ahead of the walk.** `find`, `tree`, `suid-scan`, `world-writable`, `secrets-scan` and `grep -r` listed one directory, waited for the reply and listed the next, so over a link with latency their time was the round trip multiplied by the number of directories. They now keep 16 calls in flight, or 32 once the fastest reply seen has taken 5 ms or more, and print in the same depth-first order as before: the output of a command is unchanged, line for line. Measured against two lab Linux knfsd servers. With a 10 ms round trip, over 1,011 directories and 10,000 files: `find` went from 10.7 s to 0.63 s on NFSv3 and from 32.0 s to 0.60 s on NFSv4.2, and `grep -r` from 115 s to 4.1 s and from 137 s to 4.2 s. On a sub-millisecond link, over 10,100 directories and 100,000 files: `find` from 1.2 s to 0.26 s (NFSv3) and from 3.7 s to 0.32 s (NFSv4.2), `grep -r` from 12.1 s to 2.1 s and from 14.9 s to 2.4 s. For scale, the Linux kernel client on the same fast link takes 3.8 s for that `find` and 43 s for that `grep -r` over NFSv3.
- **`grep` searches a file as it is read.** It used to read each file whole, up to 256 MiB, before looking at the first 512 bytes to see whether it was a binary; a binary now costs one READ. Memory no longer grows with the file. On a mix of 2,000 text files, 400 MiB of binaries and one 300 MiB log, with a 10 ms round trip, a recursive search went from 24.9 s to 1.5 s and from 270 MiB of memory to 52 MiB, and it now searches the log (see Fixed).
- **`get -r` and `put -r` work across the whole tree at once** instead of eight files of one directory at a time with the subdirectories one after another. `get -r` no longer hashes files whose hash is never shown, and writes a file that fits in one reply without a writer thread. 10,000 files in 1,011 directories with a 10 ms round trip: `get -r` from 32 s to 4.2 s on NFSv3 and from 53 s to 4.4 s on NFSv4.2; `put -r` from 77 s to between 11 and 20 s on NFSv3. 100,000 files on a sub-millisecond link: `get -r` from 7.3 s to 4.3 s.
- **NFSv4 creates files in parallel.** Creation ran one file at a time under a single open-owner, so `put -r` of 10,000 files over NFSv4.2 took 270 s with a 10 ms round trip; it takes 23 s. NFSv4.0 keeps a sequence per open-owner, so each create in flight takes an owner of its own from a pool; in a session one owner serves them all.
- **Directory listings ask for the page size the server prefers** (NFSv3 FSINFO `dtpref`, NFSv4 `maxread`; 512 KiB on the lab servers) instead of a fixed 64 KiB. A directory of 200,000 entries with a 10 ms round trip lists in 2.3 s instead of 11.4 s.
- **An NFSv4 listing is one round trip** for a directory that fits in a page. The shell spent two more per directory on the attributes of `.` and the handle of `..`; they now come in the COMPOUND that carries the first page.
- **NFSv2 listings, and NFSv3 listings from a server without READDIRPLUS, look their entries up 16 at a time** instead of one after another. `find` over 11,000 entries of a Linux export with `nordirplus`, with a 10 ms round trip: 147 s to 8.2 s.
- **A single file is transferred with 32 calls in flight to a far server** (fastest reply 5 ms or more), where it kept about 4 MiB in flight whatever the distance, and a slow call no longer idles the ones behind it: data is handed over in file order, and a new call used to start only when the oldest in flight had been answered. A 1 GiB `get` went from 3.8 s to between 1.2 and 1.7 s with a 10 ms round trip, and from 15.3 s to 5.7 s with a 50 ms one. A 1 GiB `put` took between 1.4 and 2.5 s against 3.6 s with 10 ms, and 7.2 s against 15.2 s with 50 ms, in the runs where the server's disk was not what set the pace; uploads vary more from run to run. To a near server the depth is as it was, because more calls measured slower there: a 1 GiB download on a sub-millisecond link takes 0.47 s before and after (the Linux kernel client takes 0.52 s).
- **Shell `get`, `put`, `cp` and their `-r` forms are pipelined.** Transfers keep several READs or WRITEs in flight (about 4 MiB worth, 4 to 16 calls, each on its own pooled connection) instead of one at a time, use the server's advertised transfer size (NFSv3 FSINFO, NFSv4 `maxread`/`maxwrite`, clamped to 4 KiB..1 MiB) instead of a fixed 64 KiB, and upload with `UNSTABLE` writes plus one COMMIT, checked against the write verifiers, instead of a `FILE_SYNC` write per chunk. Download hashing and local writes run on their own thread. Measured over NFSv3 and NFSv4 against a lab Linux knfsd export on XFS (sub-millisecond RTT): a 192 MiB `put` went from 44 to about 1,100 MiB/s, a `get` from about 220 to 400 MiB/s (limited there by SHA-256 on a CPU without SHA-NI; about 1.7 GiB/s with hashing set aside), a 64 MiB remote `cp` from 1.6 s to 0.1 s, and a 300-file `get -r` / `put -r` from 0.07 / 0.86 s to 0.02 / 0.58 s.
- **Whole-file reads in the shell use the same engine.** `cat`, `grep`, `last`, `lastb` and `lastlog` read through `ShellOps::read_file`, now a provided method on the pipelined transfer instead of a sequential 64 KiB loop per version: a 64 MiB `grep` went from 0.22 s to 0.10 s on NFSv3 and NFSv4.
- **NFSv2** gets the same pipelining with its 8 KiB transfers and 16 calls in flight. Measured live against a lab Linux knfsd serving only NFSv2: a 16 MiB `get` went from 0.21 s to 0.065 s, and a 16 MiB `put` takes about 6 s against 41 s one write at a time -- the server holds each lone v2 write for write gathering (`wdelay`) and syncs every one, so overlapping them is most of the gain. (The previous `put` could not be timed: the server rejected its 64 KiB writes.) An in-process NFSv2 server test checks over real RPC and TCP that 16 calls are in flight.
- The shell's connection pool keeps up to 32 idle connections per identity so a command's parallel connections are reused, and handing a connection back no longer drops it when the per-key queue is momentarily locked.
- RPC connections set `TCP_NODELAY`, so the tail of a large request does not wait on Nagle's algorithm.
- **Privileged-port binding starts at a random offset** in the 300-1023 range instead of always scanning from 300, so concurrent connections spread across the range and reach a free port faster on shared hosts where many low ports are in use. This now applies to MOUNT connections as well as NFS data connections.
- **Escape probing runs up to 4 candidates in parallel** instead of one at a time. The bounded-concurrency window from the transfer engine is reused; with stealth pacing active, probing falls back to sequential. Measured on Squashed (4 exports, 6647 candidates): 1m32s vs 3m39s sequential.
- **Escape scoring accounts for squash mode.** `score_tree_top()` adds an `access_rank` bonus, so handles on `no_root_squash` exports rank above `all_squash` ones, and v3 handles on a mixed-squash server consistently outscore v4 handles where everything is squashed.

### Fixed

- **A run of shell commands stalled for seconds once the reserved source ports ran out.** Every connection binds a source port between 300 and 1023, a port stays in TIME_WAIT for a minute after its connection closes, and `bind()` refused it. After about twenty commands in a row, each leaving its connections behind, the tool slept in two-second steps waiting for ports and then fell back to an unprivileged one, which a `secure` export refuses. Sixty 1 GiB downloads run back to back took 0.47 s each, then 4.5 to 8.6 s for several, then 0.47 s again; they now take 0.47 to 0.67 s throughout. `onc-rpc-client`'s `TokioConnector::connect_with_port` sets `SO_REUSEADDR`, and reports a port that a live connection to the same destination is using as `AddrInUse`.
- **`--delay` and `--jitter` did not space out the calls of a transfer.** A `get` or `put` kept 4 to 16 calls in flight, each waiting the delay at the same moment, so they reached the server together at a multiple of the rate that was asked for. With a delay configured every shell command now keeps one call in flight.
- **`grep` skipped a file over 256 MiB without saying so**, and so did every tree command with anything it could not read: an unreadable directory was silently left out of `find`, `grep -r` and the scans. `grep` now searches files of any size, and each command reports on stderr how many files or directories it could not read, with the first of them.
- **`get -r` gave up at the first subdirectory it could not list**, and left an empty local file for every entry it could not read. It now counts what it could not fetch, goes on, and creates a local file only once the first READ has succeeded. `put -r` goes on past a directory it cannot read the same way.
- **`put` needed as much memory as the file was large**, and `put -r` as much as eight of its files. The local file is read as it is sent: a 1 GiB upload peaked at just over 1 GiB of memory and now at 24 MiB.
- **Server-supplied names reached the terminal raw.** The shell printed file names and link targets as the server sent them (`ls`, `tree`, `find`, `grep`, `readlink`, `exports`, the scan commands), and `scan` and `escape` did the same with export paths, client lists and mount-table entries. A name carrying an escape sequence or a newline could redraw the operator's screen or forge a line of output. They are sanitized before printing.
- **`get -r` could write outside its download directory on Windows.** The check on a server-supplied name refused `/` and `..` but not `\` or `:`, so `..\..\x` passed as one path component. Off Unix a downloaded entry is now saved under a percent-encoded name in which no reserved character survives, a trailing dot or space is kept, and a device name (`NUL`, `CON`, `COM1`) does not open the device.
- **F-7.2 (`insecure`) was only ever tested on a server's first export.** The unprivileged-port MNT bound source port 1024 for every export; the second connection to the same mount daemon found the address in use, the probe failed, and the failure was read as the `secure` option at work. The system picks the source port now. Against a lab server with `insecure` on 22 of 65 exports, `analyze` reported 1 before and those 22 after. A mount the probe obtains is undone.
- **F-2.11 (LOOKUPP escape) was reported Critical on every export of a Linux server.** It fired whenever LOOKUPP climbed one level, with "Root not positively confirmed" as evidence. Climbing the path of directories an NFSv4 server publishes down to its exports (the pseudo-filesystem, RFC 7530 sec. 7.3) is by design, and its top shows nothing of the server's root. The finding is raised when the top of the climb shows a real root file system; the evidence names the paths found.
- **F-3.4 could be decided by a stand-in probe that read every failure as "AUTH_SYS accepted".** SECINFO was asked with AUTH_NONE only, which Linux knfsd turns away, so the export's flavor list was never read there. It is asked again with AUTH_SYS, and F-3.4, F-1.7, F-3.7 and F-3.9 are judged from the list. The stand-in LOOKUP counts only success as accepted and only `NFS4ERR_WRONGSEC` as refused, and its finding no longer states that Kerberos is not offered.
- **F-3.8 (RPC-with-TLS) missed a server that speaks NFSv4 alone.** The probe is an NFSv3 NULL, and the `STARTTLS` token was read only when that call succeeded; such a server turns the call down in an accepted reply that still carries the token (RFC 9289 sec. 4.1). `onc-rpc-client`'s `RpcClient::reply_verf` now holds the verifier of every accepted reply, whatever its `accept_stat`, and is cleared by a call that gets none.
- **F-1.8 (`AUTH_TOOWEAK`) could not be raised on the servers it describes.** Its check ran only on a handle that had passed a test GETATTR, which is the call such a server refuses. The handle test notes the refusal and the finding is raised from it.
- **`scan` could lose a host's export list from one run to the next** when the portmapper answered over UDP only. The MOUNT client was pinned to the first mount port out of a hash set that mixed the TCP and UDP registrations; a mount daemon without a fixed port registers a different port for each, and a TCP connection to the UDP one is refused. The port now comes from the TCP registrations (MOUNT v3 first, lowest port on a tie).
- **A name could be displayed as something it is not.** The Unicode bidirectional controls, zero-width characters and line separators are not control characters, so the terminal sanitizer let them through: `cod<U+202E>gpj.exe` was drawn as `codexe.jpg`. The reports already rewrote them; the shell, `scan`, `escape` and `analyze` now do, by one shared rule.
- **A file whose name is not UTF-8 could not be reached.** The shell held names as text: such a name was listed with replacement characters, and typing what was listed named a different file or none. The FUSE mount passed names between the kernel and the server through the same lossy conversion in both directions, and `nfs-v2` and `nfs-v4` replaced the bytes while decoding. Names and symbolic-link targets are bytes from the wire to the shell and the kernel, over NFSv2, NFSv3 and NFSv4. See Added for how the shell shows and reads them.
- **`get -r` saved two names that differ only in bytes that are not UTF-8 over each other**, since both became the same text. On Unix a downloaded file is named by the remote name's bytes.
- **A FUSE `touch` over NFSv2 set the file's times to 1970.** NFSv2 has no "set to the server's time"; the mapping sent zero. It sends the convention NFSv2 clients and servers use in its place (`useconds` of 1,000,000, with this machine's clock in the seconds). A time after 2106 was sent as zero too, and is now the last time the field can carry.
- **A truncate to 4 GiB or more over NFSv2 was reported as done and did nothing**: the size was sent as "leave unchanged". It is refused with `EFBIG`, as is a read or write at an offset past 32 bits, which surfaced as `EIO`.
- **A FIFO was listed as a character device 255:255 over NFSv2.** NFSv2 has no file type for a FIFO; a server sends one as a character device whose device number is all ones. The shell and the FUSE mount report it as a FIFO, report no device number for entries that are not devices, and read a device number with 12 bits of major and 20 of minor instead of 8 and 8.
- **The NFSv2 and NFSv4 credential ladders recognised a refusal by searching the error text** (`ACCES` or `PERM` anywhere in it over NFSv2), so a file name could start an escalation. They read the status, as the NFSv3 ladder does.
- **`nfs-v2`'s `read_file` read up to its limit before refusing a file over it.** A file reported as 1 GiB cost 32,768 READs and 256 MiB of buffer before `TooLarge`. It refuses on the first READ whose attributes report a size over the limit; the cap on what is assembled stays, for a server that reports a small size and keeps sending.
- **`nfs-v2` documentation said things the RFCs do not.** NFSv2 lacks security-flavor negotiation, not flavors other than AUTH_SYS (RFC 2623 sec. 2.7); a file size is unsigned and reaches 4 GiB, not 2; the Linux server sends a FIFO as NFCHR, never as type 8; `totalcount` and `beginoffset` are unused, not required to be zero. A claim that servers squash root on NFSv3 and not on NFSv2 had no source and is removed.
- **F-7.3 (nohide/crossmnt) could not fire against Linux knfsd.** The check skipped every entry of the export root that came without a handle, and knfsd sends a READDIRPLUS entry that is a mount point without one. F-4.4 skipped the same entries. Both now work on one listing of the root in which such entries are completed by LOOKUP (at most 256 per export), and also on an export served without READDIRPLUS (`nordirplus`). Live-tested against `crossmnt` exports both ways.
- **A check that reached no verdict left its finding out without a word.** `analyze` now records such checks, with the export and the reason, and every report prints them under `Not tested`; see Added. An escape search whose probes went unanswered used to end as "unsupported handle format".
- **The escape search read refusals out of error text**, which only the NFSv3 probe wrote in a form it recognised, so an NFSv4 `NFS4ERR_ACCESS` on a candidate handle never counted as "the handle is real". Probes return a typed refusal.
- **`escape` could report `root_squash` or "read-only" from a failed call.** When the second identity's read of the squash probe failed for any reason but permission, the export was ranked `root_squash`; when ACCESS got no answer it was ranked read-only. Both are now "unknown".
- **`uid-spray` logged a server error as "access denied"** and reported a confirming read that failed for a reason other than permission as "read refused". Both are now "no verdict", with the count of identities that got one.
- **The WebNFS and `NFSPROC_ROOT` seeds of `escape` ran a MOUNT of `/` first**, so they were never tried on a server that refuses that mount, which is where they matter. They go straight to the NFS port. The NFSv2 public-handle check of `analyze` walked `etc/shadow` one LOOKUP per component and called it a multi-component LOOKUP; it sends one (RFC 2054 sec. 6).
- **A write probe's test file that could not be removed went unreported.** `analyze --allow-write` warns, naming the export and the file.
- **Tab completion over NFSv2 could run for ever** against a server that kept answering a listing with a page of `.` and `..`: the loop counted the names it kept, not the entries it read.
- **The NFSv3 shell and FUSE mount could not list a directory on a server without READDIRPLUS.** Such a server answers `NFS3ERR_NOTSUPP`, which RFC 1813 lists for READDIRPLUS (sec. 3.3.17) and not for READDIR (sec. 3.3.16). `ls`, tab completion, the FUSE `readdir` and every command built on a listing failed there. `nfs-v3`'s `list_dir` and `list_dir_capped` now carry on with READDIR, and the shell looks up the entries READDIR gives no attributes for. `uid-spray`'s confirmation of a directory hit and `escape`'s root-directory check fall back the same way.
- **A directory that changed while it was being listed failed the listing.** A server rejects the cookie of a changed directory with `NFS3ERR_BAD_COOKIE` (RFC 1813 sec. 3.3.16); `list_dir_capped` now starts over once from the beginning and only passes a second rejection on.
- **`analyze` could read one directory for ever.** The F-7.3 (nohide) and F-4.4 (world-writable directory) checks paged through an export's root until the server said the listing had ended, so a server that never said so kept the run going, with a GETATTR per entry. They stop after 10,000 entries.
- **`brute-handle` counted a probe that got no verdict as a miss.** A timeout, a reset connection or an open circuit breaker fell into the same arm as `NFS3ERR_BADHANDLE`, and so did a status that reports trouble on the server (`NFS3ERR_JUKEBOX`, `NFS3ERR_IO`, `NFS3ERR_SERVERFAULT`). A sweep could pass the handle it was looking for, and went on "missing" every candidate once the breaker had opened. A lost probe is now sent once more; candidates that stay without a verdict are counted and reported at the end, and the sweep stops after 16 of them in a row. An RPC-level rejection is still an answer: Windows Server refuses a forged handle with `GARBAGE_ARGS` where Linux answers a status.
- **A read or a listing that the server refused for a reason other than permission reached FUSE as `EIO`.** The NFSv3 shell backend dropped the status of a failed READ or READDIRPLUS on the way up; it is kept, so `ESTALE`, `EISDIR`, `EINVAL` and the rest arrive as themselves. The same goes for `mknod`, which also reported a transport failure as "unexpected server response".
- **The NFSv3 credential ladder recognised a refusal by searching the error text** for `NFS3ERR_ACCES`. It reads the status now, so a file name or a server-supplied string containing that text cannot start an escalation.
- **`NFS3ERR_JUKEBOX` was taken as an answer.** The status asks the client to wait and send the request again (RFC 1813 sec. 2.6). No subcommand did. The pooled transport now sends the call again, up to four times over 3.75 s, each attempt through the circuit breaker check and the stealth delay, for the requests that are safe to send twice: the reads, WRITE, COMMIT, an UNCHECKED or EXCLUSIVE CREATE and an unguarded SETATTR. MKDIR, SYMLINK, MKNOD, REMOVE, RMDIR, RENAME, LINK, a GUARDED CREATE and a guarded SETATTR are still sent once: a second attempt would report `NFS3ERR_EXIST`, `NFS3ERR_NOENT` or `NFS3ERR_NOT_SYNC` if the first had taken effect after all.
- **`uid-spray` kept using a connection after a timed-out call** when sweeping more than one GID per UID: the reply could still arrive and be taken for the next candidate's. The sweep stops there, as its log line already said.
- **A FUSE `utimens` with a time after 2106 set the time to 1970 over NFSv3.** `nfstime3` holds 32 unsigned bits of seconds; a later time is now clamped to the last one it can hold.
- **`nfs-v3` could not encode `mknoddata3`'s `default: void` arm** (RFC 1813 sec. 3.3.11), the MKNOD of a type that has no body, and forgot the type when decoding one. See Changed.
- **`nfs-v3` and its documentation cited RFC 1813 sec. 2.6 for the bearer-token property of file handles.** That section defines the error numbers; the statement about stolen and guessed handles is RFC 2623 sec. 2.6. `Nfs3Error::is_transient` was documented as a circuit-breaker input, which it is not, and `HTB results` called Windows' `GARBAGE_ARGS` an `NFS3ERR_BADHANDLE`.
- **CALLIT relay had no timeout** -- `callit_mount()` and `callit_mount_v1()` sent the RPC call and then waited indefinitely for a reply. Modern rpcbind often restricts or silently drops CALLIT (RFC 1057 Appendix A, proc 5), so the escape pipeline and scanner hung forever when the portmapper did not respond. Both calls now time out after 10 seconds.
- **The FUSE mount carried out `renameat2` flags as a plain rename.** `mv --exchange` on the mount moved one file over the other instead of swapping them, destroying the target. NFS RENAME cannot exchange names, refuse to replace, or leave a whiteout, so the mount now refuses every rename flag with `EINVAL`, as the Linux NFS client does.
- **`--aux-gids` was dropped as soon as escalation started** -- every credential-ladder rung, the shell's `uid`/`gid`/`su`, and the FUSE ladder rebuilt the AUTH_SYS credential with only the primary GID, so a group granted through `--aux-gids` never reached the server once a first attempt was refused (for example `--uid 0 --aux-gids 522` under `root_squash`). The operator's groups now go with every credential.
- **Shell lookups did not escalate** -- `cd`, `cat` and every other path walk failed at the first directory the identity could not search, before the read ladder ever ran. LOOKUP now walks the credential ladder per component, like directory listing and READ, on NFSv2, v3 and v4.
- **`analyze` wrote to the server without `--allow-write`**, against the read-only default every other subcommand follows (see Changed).
- **`put` over an existing, larger file kept its old tail.** The create step sent only the mode, and UNCHECKED CREATE / OPEN leave an existing file's size alone, so the result was the new data followed by the rest of the old file. `put`, `put -r` and `cp` now create with size 0, which truncates an existing file in the same call.
- **NFSv2 `put` sent 64 KiB WRITEs**, over the protocol's 8 KiB `NFS_MAXDATA`, and a real server rejects them (`Garbage arguments`), so v2 uploads of more than 8 KiB failed. NFSv2 transfers now use 8 KiB, and offsets beyond NFSv2's 32-bit range are an error instead of silently becoming `u32::MAX`.
- **The NFSv2 shell used a connection pool of its own** with the default four idle connections instead of the session's pool, unlike the v3 and v4 shells. It now shares the session pool and its credential, which also makes `--short-token` apply to v2 as it does to v3 and v4.

- **NFSv4 findings were missed on a server with no NFSv4.0** -- the NFSv4 probes of `scan`, `analyze` and version detection now fall back to an NFSv4.1 session, so such a server's pseudo-filesystem exports and NFSv4 findings are reported. The SECINFO_NO_NAME and GETDEVICELIST probes now run in a session, as the protocol requires.
- **A failed NFSv4 SETATTR and a denied LOCK or LOCKT were reported as an RPC decoding error** instead of the server's status.
- **NFSv4 attribute decoding stopped at `supported_attrs`**, and the block count of a write delegation's space limit was wrong.
- **Reclaiming an NFSv4 open after a server restart always claimed read access.**
- **`onc-rpc-client` failed a call when the server sent a call of its own on the connection.**
- **NFSv4 READDIR paging** stops on any cookie already seen, not only on one repeated straight away.
- **NFSv4 attribute numbering** -- word-1 attributes from 51 onward were decoded one position off: `time_delta` was reported as ctime, `time_metadata` as mtime, and `time_modify` was read as an 8-byte `mounted_on_fileid`. `AttrRequest::shell_attrs()` asked for the same wrong bits. Both now follow RFC 7530 sec. 5.6 (`time_metadata` 52, `time_modify` 53, `mounted_on_fileid` 55), so NFSv4 `ls -l` times are correct.
- **Process abort on a forged element count** -- the NFSv4 GETATTR and READDIR decoders and the CALLIT MOUNT v3 decoder reserved memory from an unchecked wire count. A count of `0xFFFFFFFF` asked for 16 GiB up front and aborted the process wherever that reservation failed. All three now use the capped `onc_xdr::vec_with_capacity`.
- **NFSv4 open-owner seqids** -- the seqid advanced before each OPEN, OPEN_CONFIRM and CLOSE was sent, even when the op never ran (a stale directory handle stops the COMPOUND at PUTFH) or returned one of the errors RFC 7530 sec. 9.1.7 exempts. One failed create left the shell's session permanently out of step. The seqid now advances only when the reply shows the server consumed it, and the shell drops and re-establishes a session the server refuses with `NFS4ERR_BAD_SEQID`, `STALE_CLIENTID` or `EXPIRED`.
- **NFSv4 `lock` / `unlock`** -- LOCK took two values from the open-owner sequence and LOCKU used the open-owner's instead of the lock-owner's, so a compliant server refused both. Each lock now uses a fresh lock-owner whose sequence is tracked in `LockState`.
- **NFSv4 whole-file helpers** -- `read_file` is capped at 256 MiB, `write_file` resends after a short write and fails on a write that accepts nothing, every chunk is `FILE_SYNC4` (no COMMIT or write verifier to lose data on), a failed final GETATTR is an error instead of zeroed attributes, and both send CLOSE even when the transfer fails. `lookup` and `open_*` return `MissingResult` instead of default attributes when GETATTR is missing.
- **NFSv4 SETCLIENTID verifier** -- was a constant, which tells the server a re-established session is the old incarnation. Each `establish` now sends a new verifier, so the server discards stale state.
- **NFSv4 `readdir_plus` handles** -- the file handles requested per entry were decoded and thrown away; `Nfs4DirEntry::fh` is now filled.
- **NFSv2 `root()`** -- sent NFSPROC_ROOT twice with incompatible decoders, so it could never return a handle. It now sends one call and accepts an empty body, a status, a bare handle, or a status followed by a handle.
- **Oversized RPC replies** -- a reply over the 8 MiB limit returned `WrongLength`, which counts as reusable, so the pool requeued a connection whose unread fragment body was still in the socket. It now returns `FragmentedReply`, which poisons the connection.
- **Cancelled calls** -- `DirectTransport::call_as` restores the transport's own credential even when the call's future is dropped, and the pool discards a connection whose call was cancelled before the reply was read.
- **Hex input** -- the four hex parsers (`--handle`, `--short-token`, `--auth-dh-pubkey`, `mount-handle`, `append 0x...`, `decode`) panicked on a multi-byte character, silently turned unaligned pairs into zero bytes, and accepted a leading `+`. They now share one byte-level decoder that rejects anything but hex digits after an optional `0x`.
- **Unlisted protocol values** -- `auth_stat`, `auth_flavor`, `ftype3` and `mountstat3` gained an `Unknown(u32)` variant. An unlisted verifier flavor, rejection code, file type or MOUNT status no longer fails the decode of the whole reply, and a MOUNT refusal is no longer counted as a transport failure by the circuit breaker. MOUNT v1 errno values outside the named set keep their value instead of becoming `MNT3ERR_SERVERFAULT`.
- **Circuit breaker** -- the error rate is kept as a running count instead of a scan of the whole window on every call, and the window no longer discards its history during the first minute after boot.
- **Login records** -- `wtmp`, `btmp` and `lastlog` integers are decoded as little-endian rather than in the host's byte order, and addresses are read byte by byte.
- **Unknown-lint warnings** -- removed `linker_info` and `duplicate_features` from the lint table; rustc 1.95 knows neither and warned on every target.
- **Global network flags were ignored outside some subcommands** -- `--rpc-port` is now honored by every portmapper and rpcbind query (`scan`'s own DUMP and GETPORT also connected to 111 regardless). `--mount-port`, `--nfs-port`, `--rpc-port` and `--privileged-port` are now honored by every pooled NFS connection, whose MOUNT and NFS port lookup ignored them. `analyze` now honors `--nfs-port`, `--rpc-port`, `--skip-rpc`, `--skip-mountd` and `--timeout`. Shell and mount version detection honor `--rpc-port`, `--skip-rpc` and `--timeout`.
- **`analyze` rquota check bypassed `--proxy`** -- the F-5.15 check looked up rquotad with a direct TCP connection to port 111; it now goes through the proxy and honors `--rpc-port` and `--skip-rpc`.
- **`scan` sent MOUNT MNT with AUTH_NONE**, which a `sec=sys` mountd refuses. It now presents the global AUTH_SYS identity (`-u`/`-g`/`--hostname`/`--aux-gids`) and honors `--privileged-port`.
- **Shell help hid `verifier` on NFSv4**, where the command works.
- **F-5.9 never fired on a server that speaks NFSv4.1** -- the execute-implies-read check looked for "Linux knfsd" in the implementation fingerprint, but EXCHANGE_ID takes over that fingerprint whenever the server speaks NFSv4.1, and Linux knfsd sends no implementation ID. The null-filename probe that identifies Linux knfsd now always runs, and F-5.9 keys on it.
- **`shell --short-token` help** pointed at an analyzer probe that does not exist; it now says where a token comes from (a reply verifier in a packet capture).
- **Crate README examples did not compile** -- they passed a raw `tokio::net::TcpStream` where the clients take `TokioIo`, and used wrong paths, constructors and field names. Every crate's `README.md` is now compiled as a doctest (`cargo test --doc`, run by `make test-matrix` and CI), so the examples stay correct.
- **`analyze` found nothing to test on a flat-namespace NFSv4 server** -- when MOUNT returned no exports and the pseudo-FS walk found no fsid boundary below the root, as on Amazon EFS, every per-export check was skipped; with the portmapper closed, the server was not even seen to speak NFSv4. The analyzer now confirms NFSv4 with an RPC NULL on the NFS port when the portmapper reports no versions, and when the pseudo-root lists real entries and SECINFO succeeds on one of them, it analyzes the root as a single `/` export.
- **F-5.10 called every microsecond `time_delta` a Solaris server**, though NetApp ONTAP reports the same granularity. The finding is now titled "Non-Linux NFS server detected" and names Solaris and ONTAP as known sources.
- **`escape` labelled root-squashed exports as no_root_squash** -- the access-rank probe read `/etc/shadow` as uid 0 claiming the shadow group, which root_squash keeps, so a squashed root still read it. The probe now claims uid 0 and gid 0 alone; the NFSv4 probe also ran as the operator's identity rather than root.
- **F-3.8 (RPC-with-TLS) never fired against Linux and could fire without TLS** -- the probe put a STARTTLS verifier in the call, which RFC 9289 forbids, and counted any accepted NULL as TLS support. It now sends the RFC 9289 sec. 4.1 probe and requires the STARTTLS token in the reply verifier.
- **F-5.15's group quota probe sent its arguments out of order** -- RQUOTA v2 GETQUOTA takes the quota type before the id, so the type went out as the GID.
- **AUTH_DH timestamps were 59 days old** -- they counted from March 1, 1970, as RFC 1057 says, but deployed AUTH_DH (RFC 2695) counts from the Unix epoch, so every credential fell outside its window.
- **F-7.1 reported exports found through the NFSv4 pseudo-FS as world-accessible**, with no host list behind it. Those exports carry no ACL on the wire and are no longer judged.
- **F-2.12 reported an export's own ancestor as a sibling** -- the check climbed to the pseudo-root and compared only the export's last path component, so `/srv/nfs/public` reported `srv`. It now compares at every level on the way up, which also finds siblings below the root.
- **F-2.3 could not fire for an unsigned Windows NFSv3 handle** -- 32-byte Windows handles were recognised only by a non-zero signature; an export-root handle with signing disabled is now recognised by its layout.
- **`decode` missed NetApp ONTAP handles below a volume root** (the object and parent blocks differ there), and read an FSID_UUID8 handle's fileid as half of a ZFS UUID.
- **The EXCHANGE_ID fingerprint tested the wrong pNFS bits** (0x20 and 0x40 instead of RFC 5661's 0x20000 and 0x40000).
- **The NFSv4 pseudo-FS walk stopped after eleven directories** whatever their depth; depth and directory count are now limited separately.
- **`--hostname` was ignored on several paths** -- the analyzer's NFSv4, WebNFS, RQUOTA and NFS_ACL probes, `scan`'s pseudo-root listing, `uid-spray`, the `brute-handle` owner retry and `escape --read-shadow` used a fixed `localhost` or `nfswolf` machinename.
- **`get` aborted on files over 256 MiB** -- the in-memory read cap applied to streamed downloads; a download now stops only once it runs 256 MiB past the size GETATTR reported.
- **`scan -f FILE` resolved some file names as hostnames** -- a path containing `/` and not ending in `.txt` went to DNS; `-f` now always reads the file.
- **FUSE reads handed a short server reply to the kernel**, which takes it as end of file; reads now continue to the requested size or the server's EOF flag.
- **FUSE writes answered the kernel with the server's count**, which is short whenever the server accepts fewer bytes than it was sent -- always over NFSv2 for a write above 8 KiB. A write now continues until the kernel's whole buffer is on the server; with `fuser` 0.23 the kernel fails an `O_DIRECT` write that is answered short with EIO.
- **A FUSE write above the server's transfer size reset the connection** -- the kernel hands over up to 1 MiB at a time and the adapter sent it as one WRITE, so `dd bs=1M` (buffered or `O_DIRECT`) failed with EIO against a server advertising less. Each WRITE now carries at most the advertised size (`wtpref`/`wtmax`, `maxwrite`, or NFSv2's 8 KiB).
- **`ln -s` on the FUSE mount reported EIO although the link was created** -- the reply described what the link pointed to, and the kernel fails SYMLINK unless it gets a symlink back; a dangling target had nothing to describe at all. The reply now describes the link itself.
- **Device nodes on the FUSE mount showed the wrong numbers** -- only the major was passed up, so `1:3` read back as `0:1` and opening the node reached a different device. Attributes now carry the kernel's packed device number.
- **A file no identity can read failed with EIO on the FUSE mount**; it now fails with EACCES, as the same refusal does everywhere else.
- **NFSv4 SETATTR sent no timestamps**, so `touch -d` on an NFSv4 mount reported success and changed nothing. `time_access_set` and `time_modify_set` are now sent, as client time or server time.
- **Device nodes read back as `0:0` over NFSv4** -- the backend never asked for `rawdev` and the decoder skipped it. It is now requested, decoded and passed up, so a node made over NFSv4 shows the numbers it was created with.
- **`mknod` on an NFSv2 mount failed with EIO**; NFSv2 has no MKNOD, and the mount now says so with ENOTSUP.
- **FUSE `mknod` created a character device 0:0 for a FIFO or socket**, and matched sockets on the wrong mode bits; both are now created as themselves over NFSv3 and NFSv4.
- **`escape-root` set the shell's path to `/ [escaped]`**, which then prefixed every path `find`, `grep` and the scans printed; the marker is now in the prompt only.
- **`world-writable` listed every symlink** (Linux reports symlinks as 0777), and **`root` on NFSv3/NFSv4** said the server returned no handle without sending anything.
- **Missing stealth delays** -- `scan` did not wait before UMNT, between the version probes on one connection, or between the pseudo-root's SECINFO calls, and the escape handle probe did not wait before UMNT. That probe also left its MOUNT v1 rmtab entry behind.
- **`scan` fell back to AUTH_NONE for the NFSv4 pseudo-root only when the TCP connect failed**; it now retries with AUTH_NONE when AUTH_SYS cannot list the root.
- **NFSv4 seqids wrapped to 0** -- after `u32::MAX` the next seqid is 1 (RFC 7530 sec. 9.1.3). `Fattr4Decoded::is_empty` also ignored the space attributes.
- **`onc_xdr::vec_with_capacity` capped elements, not bytes** -- a forged count could still reserve 1 Mi elements of a large type (hundreds of MiB for NFSv4 COMPOUND results); the cap is now 1 MiB of memory.
- **CI did not test the protocol crates** -- the test, clippy and rustdoc jobs ran without `--workspace`, and the MSRV job's `rustup default` was overridden by `rust-toolchain.toml`.

### Added

- **`nfs-v3`: `Nfs3Client::with_dir_page_size`** sets the reply size asked for per page of a directory listing (`maxcount` of READDIRPLUS with an eighth of it as `dircount`, `count` of READDIR), with `dir_page_size` to read it back and `DEFAULT_DIR_PAGE` (64 KiB) as the value until it is set.
- **`nfs-v4`: `Nfs4Client::list_dir_around`** returns a `DirListing`: a directory's entries with its own attributes and its parent's handle and attributes, from one COMPOUND when the directory fits in a page. The caller chooses the READDIR page size; in a session it is kept under the reply size the session allows, and a server that finds the page too large is asked again at `DEFAULT_DIR_PAGE`.
- **The shell shows and reads any file name, in printable ASCII.** A name is bytes; the shell writes one with `\xNN` for every byte outside `0x20` to `0x7E` (and for a `/` inside a name) and `\\` for a backslash, and reads the same form back: `cat caf\xc3\xa9.txt`. Valid UTF-8 is escaped as well, because drawn text cannot be trusted to show what is there: the precomposed and decomposed spellings of an accented letter, a Cyrillic `a` in `passwd`, and a soft hyphen or tag character inside a name all draw like another name or like nothing. Checked against a server holding ten such names, six of which a terminal cannot tell apart: each is listed distinctly and reached by typing what is listed. Typing stays lenient (a name can still be typed in its own script), tab completion inserts the listed form with white space escaped, which also makes names with spaces usable in commands that take two paths, and `find` and `secrets-scan` match a name's bytes. `help` describes it.
- **`nfs-v2`: `list_dir`, `write_all`, `readlink_raw`**, the `DirPage` and `Listing` types, `Nfs2SetAttr::UNCHANGED`, `Timeval::UNCHANGED` and `Timeval::server_time`, `NFS2_FIFO_DEV` and `Nfs2FileAttr::is_fifo`. `list_dir` pages a directory up to a limit and stops at a page it cannot follow (an empty one, or a cookie that does not advance); `write_all` splits data at the protocol's 8192 bytes per WRITE.
- **`nfs-v2` runs end to end against an in-process NFSv2 server** that reads every request through RFC 1094's XDR by field name and requires the XDR to read each of its replies back unchanged: all 18 procedures, READDIR paging and every way `list_dir` ends, `read_file` through short and empty READs, `write_all` splitting at 8192 bytes, names and link targets that are not UTF-8, SETATTR field by field, the shapes of an `NFSPROC_ROOT` reply, and each status. 34 tests; 47 deliberate breaks of the client were each caught by one.
- **`nfs-v4`: `readlink_raw`, `list_dir_raw`, `listxattrs_raw`, `listxattrs_page_raw`**, and `raw_name` on `Nfs4DirEntry`: the bytes as the server sent them, next to the text forms kept for display.
- **F-2.9 says how far the WebNFS public handle reaches.** When a server answers the public handle, `analyze` sends a multi-component LOOKUP of `etc/shadow` in each form of RFC 2054 sec. 6.1 (relative to the public directory, absolute from the server's root, and a native path behind a `0x80` byte) over NFSv3 and NFSv2, and the evidence names the ones that succeeded.
- **`analyze` reports the checks that reached no verdict.** `AnalysisResult` has an `untested` list (finding ID, export, reason) in the JSON, and the console, text, Markdown and HTML reports print it under `Not tested`, grouped by reason. Every check records it: the findings it could have raised, the export (none for a check of the host) and what failed. A call that got no reply, a reply that does not decode and a status for the server's own trouble are never read as an answer; a check whose precondition is absent is not listed. A dump without the field loads with it empty.
- **`nfs-v2` is checked against the XDR of RFC 1094** (`tests/xdr/rfc1094-nfsv2.x`, a transcription, since the RFC predates the XDR language): every argument and result of the 18 procedures, every `stat` and `ftype` value, the constants and the procedure table. The wire types gained the missing halves of their codecs (`Unpack` on arguments, `Pack` on results). No wire-format mismatch was found.
- **`nfs-v3`: `list_dir_filled` and `fill_entries`** complete the directory entries that arrive without attributes or a handle, with one LOOKUP each up to a caller-set limit, and report how many were completed, refused or over the limit.
- **`onc-rpc-client`: `RpcTransport::call_checked`**, a call that carries a predicate naming the replies that ask for the call to be made again. The default sends the call once, so existing transports are unchanged.
- **`nfs-v3` and `nfs-mount` are checked against the XDR of their RFCs.** The definitions of RFC 1813 (142 of them: every type, constant and the procedure table) and of both MOUNT versions (RFC 1813 Appendix I, RFC 1094 Appendix A) are in the crates' `tests/xdr/`. Every argument structure the crates encode and every result they decode, on success and on failure, is compared with what the RFC's own definition produces, field by field, and a field a test does not check fails it.
- **`nfs-v3` runs end to end against an in-process NFSv3 server** that reads every request through the RFC's XDR and checks its own replies against it: directory paging with the cookie verifier, a server without READDIRPLUS, stale cookies, short reads and writes, the write verifier across a restart, the three CREATE modes, the SETATTR guard, MKNOD, and names that are not UTF-8.
- **Live tests for `nfs-v3` and `nfs-mount`** (`NFS_TEST_HOST`, `NFS_TEST_EXPORT`): MOUNT, everything a client can read without changing anything, and, in a directory named by `NFS_TEST_WRITE_DIR`, a full write cycle. The read-only tests pass against Linux knfsd (kernels 6.8 and 6.12) and Windows Server, the write cycle against knfsd 6.8.
- **`nfs-v3` domain methods for what only the raw client could do:** `create_file_guarded`, `create_file_exclusive`, `make_node` with `SpecialFile` (MKNOD), `list_names_page` with `NamePage` (READDIR), `set_attrs_guarded` (the ctime guard of SETATTR), `read_link_raw`, and `PathConf`. `DirEntryPlus` and `DirEntry` have a `raw_name` with the name as the server sent it, and every method that takes a name takes bytes as well as a string, so an entry whose name is not UTF-8 can be looked up, renamed and removed.
- **`xdr-oracle`, an unpublished workspace crate,** holds the XDR-language interpreter the `nfs-v4` conformance tests introduced, so that `nfs-v3` and `nfs-mount` use the same one. It now reads procedure tables and RFC 1813's older spellings (`long`, `typedef struct ... *`).
- **NFSv4.1 and 4.2 in the `nfs-v4` library** -- one `Nfs4Client` speaks all three minor versions: sessions with slot tables and recovery, backchannel callbacks, delegations, pNFS layouts (files, flexible files, block, SCSI, objects), server-side copy and clone, sparse files, space reservation and extended attributes. Every operation (3 to 75 and 77) and every callback operation is typed in both directions, with attributes 0 to 86 as typed values.
- **`shell` and `mount` take `--nfs-version 4.1` and `4.2`** -- the tool opens the session, keeps it alive and closes it; every identity the credential ladder tries shares it, and a server that has no NFSv4.0 (Windows Server) is detected automatically. When a server refuses the anonymous stateid (`NFS4ERR_LOCKED`), files are opened by handle, so `cat`, `get` and the FUSE mount read from servers with mandatory share reservations.
- **SSV state protection in `nfs-v4`** -- subkey derivation, `SET_SSV` digests in both directions, and the SSV mechanism's integrity and sealed tokens. It is checked against the RFC and the in-process server only: a conforming server grants SSV only over RPCSEC_GSS, which the stack does not have.
- **Calls from server to client in `onc-rpc-client`** -- the `CallbackService` trait, answered by `DirectTransport`, and `MuxTransport` for concurrent calls and callbacks on one connection.
- **`nfs-v4` is tested against the RFCs and against real servers** -- every encoding is checked against the XDR published in the RFCs, the client runs end to end against an in-process NFSv4 server, and live tests (`NFS_TEST_HOST`, ignored unless asked for) pass against Linux knfsd in NFSv4.0, 4.1 and 4.2 and Windows Server in NFSv4.1: state, locks, delegation recall, directory delegations, `CB_OFFLOAD`, sparse files, extended attributes, server-side copy and clone, pNFS input and output through flexible-files layouts, block and SCSI layouts, and layout recall.
- **Linux server behaviour is allowed for in `nfs-v4`** -- the flexible-files layout and device address the Linux server sends, whose declared lengths are a few bytes off what it writes, are decoded; and `CbState` queues a recall once however often the server repeats it (the Linux server sends `CB_LAYOUTRECALL` again every 10 ms until the layout is returned).
- **Layout bodies are encoded as well as decoded** -- the bodies that differ by layout type have typed forms in both directions: LAYOUTCOMMIT and LAYOUTSTATS updates, LAYOUTRETURN bodies, layout hints and `LAYOUT_WCC` (RFC 9766) (`LayoutCommitUpdateBody`, `LayoutStatsUpdateBody`, `LayoutReturnBody`, `LayoutHintBody`, `LayoutWccBody`).
- **Placement arithmetic for every pNFS layout type** -- block and SCSI volume topologies (slices, concatenations, stripes) resolve to a device and an offset on it (`resolve_offset`), read and write extents are told apart for copy-on-write, object layouts map an offset through striping, mirroring and RAID 0, 4, 5 and PQ (RFC 5664), a flexible-files stripe is located on every mirror, and a file layout is checked against its device (`FileLayout4::validate`).
- **Callbacks are checked against what the client holds** -- a recall has to match a delegation's file handle, or a layout's type, I/O mode, byte range and stateid. CB_SEQUENCE keeps to the backchannel's negotiated operation count and reply sizes and answers a retry it did not cache with `NFS4ERR_RETRY_UNCACHED_REP`, and a callback in a minor version the client does not speak gets `NFS4ERR_MINOR_VERS_MISMATCH` before its operations are decoded.
- **Delegated timestamps (RFC 9754) in `nfs-v4`** -- `CB_GETATTR` reports them (`DelegatedAttrs`), `delegreturn_with_timestamps` sets them in the COMPOUND that returns the delegation, and `OpenArguments4` says what the server supports.
- **Session recovery and teardown follow the server's answers** -- a lost NFSv4.1 session is recovered with CREATE_SESSION on the client ID already held, and EXCHANGE_ID is asked again only when the server has forgotten it; the session is kept when DESTROY_SESSION is refused with `NFS4ERR_BACK_CHAN_BUSY`, `NFS4ERR_CB_PATH_DOWN` or `NFS4ERR_DELAY`.
- `Nfs4Client` gains SETCLIENTID and SETCLIENTID_CONFIRM as separate calls, `update_callback`, referral and migration helpers (`lookup_referral`, `get_fs_locations_guarded`, `ack_lease_moved`), `update_exchange_id`, `destroy_session`, `reclaim_complete_fs` and a COMPOUND tag (`compound_with_tag`); `ExchangeIdReply` gains trunking checks, and `CompoundBuilder` a method for every NFSv4.1 and 4.2 operation.
- `Nfs4Error::SetattrPartial` (the attributes a failed SETATTR did set), `ClientIdInUse` (the address that holds the client ID) and `LayoutTryLater` (whether the server will say when a layout is available); `nfs_status()` and the classification predicates see through all three.
- `ArgOp::min_minor_version` and `OpenRequest::min_minor_version` work out an operation's minor version from its arguments as well as its number: attributes from 56 need NFSv4.1 and from 77 NFSv4.2, as do the delegation-timestamp want bits and the extended-attribute ACCESS bits.
- **Observed identities feed the credential ladder** -- the shell and FUSE mount count the owners of every READDIRPLUS entry and LOOKUP reply; the eight most common become ladder rungs, and their groups are claimed on every rung.
- **`analyze --allow-write`** runs the squash probes; JSON results gain a `write_probes` field, and every report format says whether the probes ran.
- **`decode` recognizes handles that are not Linux knfsd's** -- AWS Storage Gateway S3 File Gateway (16 bytes, marker byte 0x43: share index, version field and inode-equivalent), NetApp ONTAP WAFL (44 bytes with a repeated 16-byte file-identifier block: volume ID, flags and generation of the file and its parent) and Amazon EFS (128 opaque bytes). Each gets its own breakdown, OS fingerprint, entropy estimate and assessment; the escape constructors build none of them.
- **`decode` recognizes ZFS on Linux knfsd** -- a UUID fsid whose high 8 bytes are zero (the 64-bit ZFS GUID) fingerprints as ZFS, the dataset GUID is printed, and the `zfid_short_t` fileid (`zf_len`, `zf_object`, `zf_gen`) is decoded, labelling root object 34 and the gen=0 wildcard.
- The shell's `id`/`whoami` prints the supplementary groups sent with the credential.
- **`uid-spray` confirms its hits** -- after the ACCESS sweep, up to 64 hits are proved with a one-byte READ of a file or one READDIRPLUS page of a directory, and each is reported as confirmed, refused, or not checked.
- `#[xdr(other)]` on one `u32` tuple variant of an `XdrCodec` enum makes it open: unlisted discriminants decode into that variant and pack back unchanged. Unit variants of data-carrying enums may give their discriminant as `= N`. Locals in the expanded code use mixed-site hygiene, and a malformed `#[xdr(...)]` attribute is reported as malformed rather than missing.
- `AsyncWrite::async_flush` (default no-op, overridden by `TokioIo`), called after every request so a buffered stream cannot hold a request back.
- `nfs_v3::decode_hex`, `Capped<T>`, `Nfs3Client::list_dir_capped` and `read_all_capped` (report whether the cap cut the result), and `From<WriteStable> for stable_how` (`write_at` accepts either).
- `Nfs2Error::TooLarge`, `Nfs4Error::TooLarge`, `Nfs4Error::WriteStalled`, and `READ_FILE_MAX_BYTES` in `nfs-v2` and `nfs-v4`.
- `Nfs4Session::record_outcome`, `LockState::record_outcome`, `CompoundRes::seqid_consumed`, `Nfs4Status::leaves_seqid_unchanged`.
- `Nfs4Client::transfer_limits` and `AttrRequest::transfer_limits` (`maxread` / `maxwrite`), decoded into the new `Fattr4Decoded::maxread` and `maxwrite`.

### Changed

- Minimum supported Rust version raised from 1.95 to 1.100. The build toolchain pins 1.101.0.
- **Breaking (`nfs-v3`):** `mknoddata3::default` is `mknoddata3::Other(ftype3)`, which encodes and keeps its type. `Nfs3Client::path_conf` returns a `PathConf` with all six PATHCONF values instead of `linkmax` alone. `set_attrs` returns the attributes after the change when the server sent them, and `commit_range` returns the write verifier, which a caller of unstable writes has to compare. `DirEntryPlus` and `DirEntry` have a `raw_name` field. Methods that took a name as `&str` take `&(impl AsRef<[u8]> + ?Sized)`; a `&str` argument still compiles.
- `nfs_v3::DirEntry` is no longer deprecated: `list_names_page` returns it.
- **Breaking (`nfs-v2`):** file names and link targets are bytes. `DirOpArgs::name`, `ReaddirEntry::name`, `symlinkargs::target` and `readlinkres::data` are `Vec<u8>`; the name parameters of `Nfs2Client` take `&(impl AsRef<[u8]> + ?Sized)`, which still accepts `&str`. `Nfs2Client::readdir` returns a `DirPage` with the reply's `eof` flag instead of a bare `Vec<ReaddirEntry>`.
- **Breaking (`nfs-v4`):** every `component4` and `linktext4` is bytes: the names in `ArgOp::Lookup`, `Secinfo`, `Create`, `Link`, `Remove`, `Rename`, the extended-attribute operations and the `OpenClaim4` variants, `CreateType4::Lnk`, `DirEntry4::name`, `ResOpData::Readlink`, `ResOpData::Listxattrs::names`, `cb::NotifyEntry4::file` and `Fs4Pathname`. `CreateType4::LnkRaw` is removed (`Lnk` takes its place). Client and `CompoundBuilder` methods take a name as any byte string, `OpenRequest` constructors take anything that converts to `Vec<u8>`, and `lookup_fh`, `lookup_from_fh` and `Fs4Locations::translate_path` take `&[impl AsRef<[u8]>]`.
- `get` with no local path, or with a directory for one, names the file by the remote name's bytes. A remote path with no last component to take a name from (`/`, `..`) is refused unless the local path is given; `get -r ..` used to download into the parent of the current local directory.
- **Breaking: the `nfswolf` binary has no Cargo features.** `fuse` and `auth-dh` are gone, and with them `--no-default-features`, `--features fuse` and `--features auth-dh`: every build is the whole tool. `mount` is compiled for Linux by target rather than by flag, and AUTH_DH is always in. The static musl release binaries now include `mount` and AUTH_DH, which they left out; the `-full` binaries are the same tool linked against glibc. The `onc-rpc-client` library keeps its own opt-in `auth-dh` feature.
- `mount` builds on `fuser` 0.23 (was 0.19), which has no libfuse backend left and negotiates `FUSE_ASYNC_DIO` by default. No build of nfswolf has ever linked libfuse3; the documentation, the Makefile and CI said it did, and the static binary went without `mount` for that reason.
- **`mount` works for non-root users.** It asked for `allow_other`, suid and dev unconditionally, which the `fusermount3` helper refuses or ignores for anyone but root, so every non-root mount failed. A non-root mount is now owner-only and `nosuid,nodev`; a root mount is unchanged in who may use it and in suid/dev passthrough.
- **The FUSE mount no longer uses `default_permissions`, and owner-bit elevation is gone.** The kernel checked file modes against the local caller, and the adapter copied the owner bits into the other bits to get non-root users past that check -- which showed a `0640` file as `0646` and still shut them out of a mode `000` file the ladder could read. The kernel now checks nothing, every request reaches the credential ladder, and `ls -l` shows the server's modes. `access(2)` and `chdir(2)` on the mount always succeed; the operation itself decides.
- **`analyze` is read-only by default** -- the squash probes, which create and remove a test file as uid 99999 and uid 0 and are the only checks for F-1.2, F-4.1 and F-7.5, run only with `--allow-write`. Without it the report states that those three were not tested.
- **The credential ladder searches UIDs and GIDs separately** -- every rung after the operator's own identity claims up to 16 supplementary groups: the file's group, the operator's `--gid`/`--aux-gids`, and the groups seen owning files. A new first rung tries the operator's own UID with those groups. Group access no longer depends on pairing the right UID with the right GID, and it survives `root_squash`, which remaps only uid 0 and gid 0 (`nfsd_setuser()`).
- **Breaking (`nfs-v4`):** `LockState` has a `seqid` field, and `Nfs4Client::unlock` takes `&mut LockState` and no longer takes the session. `Fattr4Decoded` has `filehandle`, `maxread`, `maxwrite` and `rawdev` fields, `Nfs4FileInfo` has a `rawdev` field, and `AttrRequest::shell_attrs()` asks for `rawdev`.
- **Breaking (`nfs-v4`):** operation arguments are typed (`Stateid4`, `StableHow4`, `Verifier4`, `CreateHow4`, `LayoutType4`); `reclaim_open` takes the open being reclaimed; `test_lock` takes the lock-owner to ask as and returns the conflicting lock instead of failing; a denied lock is `Nfs4Error::Denied` with its holder; `CompoundBuilder::exchange_id` takes the verifier. `OpenState` has `rflags`, `cinfo` and `attrset` fields, and `Nfs4DirEntry` has an `rdattr_error` field.
- Handle probing no longer sends an NFSv2 GETATTR for every handle variant; nothing used the answer.
- **Breaking (`nfs-v3`):** `WriteAck` has a `verifier` field carrying the WRITE's write verifier. `Nfs3Client::commit_verifier` is documented as what it is: a COMMIT of the whole file.
- **Breaking (`onc-rpc-client`, `nfs-mount`, `nfs-v3`):** `auth_stat`, `auth_flavor`, `mountstat3`, `ftype3` and `nfs_v3::FileType` have an `Unknown(u32)` variant (see Fixed), so an exhaustive `match` on them needs a new arm and they no longer cast with `as u32`.
- **F-5.9 is reported at Low**, matching the findings catalog; it was emitted at Info.
- `onc_rpc_client::RpcClient::reply_verf` keeps an AUTH_NONE reply verifier that has a body (the RFC 9289 STARTTLS token); only an empty AUTH_NONE verifier is `None`.
- `analyze --json` export entries gain `hosts_known`, false for exports found through the NFSv4 pseudo-FS; older dumps read as true.
- **Breaking (`onc-rpc-client`, `auth-dh` feature):** `des_ecb_encrypt`, `des_ecb_decrypt`, `des_cbc_encrypt` and `des_cbc_decrypt` take the key, block and IV by value; `[u8; 8]` is `Copy`.
- `analyze --json -` writes the JSON to stdout, as a bare `--json` does.
- Every public function in the library crates documents its failures: `# Errors` on the 166 that return `Result`, and `# Panics` on the two AUTH_DES encoders. Clippy's `doc_markdown`, `missing_errors_doc` and `missing_panics_doc` are now enforced, on the public API only (`check-private-items = false`).
- Lint suppressions trimmed: items only `mount` uses are compiled out where `mount` is not built instead of carrying `expect(dead_code)`, and the `similar_names`, `needless_pass_by_value`, `unnecessary_wraps`, `trivially_copy_pass_by_ref`, `cast_*`, `bool_to_int_with_if`, `unused_crate_dependencies` and `option_option` expectations are gone, fixed in the code.
- The six integration test binaries are one, `integration`, so the shared helpers are checked for dead code.
- **`--timeout` has no single default** -- scan probes default to 3000 ms, analyze probes to 5000 ms, and shell and mount version detection to 2000 ms; an explicit value applies to all of them. Established NFS sessions keep their fixed 30 s per-call deadline.
- **`--skip-rpc` now means no portmapper traffic in any subcommand**: NFS uses `--nfs-port` or 2049, and MOUNT uses `--mount-port` or probes the well-known mountd ports 2049 and 20048.
- Documentation: the README follows the shared layout, the usage docs have a `clean` page, the findings catalog matches what the analyzer emits, and every page of the docs site passes vnu and pa11y WCAG 2 AAA, which CI now checks.

### Deprecated

- `Nfs4Session::next_seqid` (advances unconditionally) and `nfs_v3::CreateMode` (no method accepts it; each CREATE mode has a method of its own), each marked `since = "2.0.0"`.

### Removed

- Four source files left over from extracting `nfs-mount` that no `mod` declaration included: `nfs-v2/src/mount.rs`, `nfs-v3/src/mount.rs`, `nfs-v3/src/error_mount.rs`, `nfs-v3/src/wire/mount.rs`. Their golden-vector tests moved to `nfs-mount`.
- **`analyze --v4-depth`**, which was accepted but never used.

## [1.3.1] - 2026-11-07

### Added

- **`clean` subcommand** -- remove your mount list entries from an NFS server. Two modes: `nfswolf clean <host> --list` inspects the mount list (MNTPROC_DUMP), `nfswolf clean <host>` drains your entries. Sends UMNTALL first (instant when the server can reverse-resolve the caller's IP), then falls back to a looped UMNT drain that decrements nfs-utils rmtab reference counts by 2 per round (v3 + v1). A stall detector bails when only other clients' entries remain, since Linux mountd matches UMNT by TCP source IP, not AUTH_SYS machinename. New "Stealth" category in `--help`.
- **`unmount_all()` and `unmount_all_v1()`** on `NfsMountClient` -- MNTPROC_UMNTALL for MOUNT v3 (RFC 1813 Appendix I sec. 5.2.4) and v1 (RFC 1094 Appendix A sec. A.5.5).

## [1.3.0] - 2026-11-02

### Added

- **Progress bars** on all long-running subcommands (`escape`, `brute-handle`, `uid-spray`, `scan`) and shell scans/file downloads via `indicatif`.
- **Verbose tracing instrumentation** -- `-v`/`-vv`/`-vvv` wired to `tracing-subscriber` filter levels. Every RPC call and network-facing function logs at debug level. All subcommands emit structured tracing spans.

### Fixed

- **`--quiet` flag honored everywhere** -- `status_info`/`status_warn`/`status_err` output now gated on `--quiet` in all subcommands, not just `scan`/`analyze`.
- **Recovery-path log noise** -- transient reconnect/retry messages demoted from `warn` to `info` so they no longer clutter normal output.
- **Clippy 1.98 compatibility** -- resolved all `clippy::needless_lifetimes` and other 1.98-era lints that broke CI.

### Changed

- README rewritten for operators: hero section shows the full attack chain with verified output format, features restructured around outcomes, comparison table replaced, installation simplified.
- Bumped `tabled` from 0.21.0 to 0.22.0.
- Pinned all GitHub Actions to SHA digests.
- Docs site restructured with feature pages and updated stats.

## [1.2.0] - 2026-08-17

### Added

- **Seven-phase `escape` pipeline** -- the `escape` subcommand was rewritten as gather seeds (MOUNT v3, MOUNT v1, NFSv4 LOOKUP, pseudo-FS walk, upward traversal), construct candidates, probe across versions with credential escalation, dedup/filter, rootfs detection, score/annotate, report. New `--json`, `--read-shadow` and `--all-handles` flags.
- **`escape --fast`** -- single-export quick escape (about 10-80 RPCs), shared by `scan --auto-escape` and the shell's `escape-root`.
- **`decode` subcommand** -- offline NFS file handle decoder: every header, fsid and fileid field, OS/filesystem fingerprint and a security assessment, with no network access.
- **Scanner port probing in parallel** and the `--rpc-port`, `--skip-rpc`, `--skip-mountd` and `--probe-port` flags.
- **NFSv4-only server support** -- analyzer discovers exports via pseudo-FS fsid walking when MOUNT is unavailable. No portmapper or mountd required.
- **`escape --all` NFSv4 pseudo-FS seed gathering** -- walks the pseudo-FS, enters every export, LOOKUPs a child to get real filesystem handles (fileid_type > 0), tries all as seeds. Cascade: v3 -> v2 -> v4 probe.
- **Handle quality annotations** -- each escape result is annotated with plain-English analysis from the handle bytes (e.g., "likely the real filesystem root, best candidate to try first" vs "may only reach the NFSv4 virtual namespace"). Results sorted best-to-worst.
- **`escape --all` v4 probe** -- when v3 and v2 probes find nothing, retries all seeds with NFSv4 GETATTR/LOOKUP probing. Critical for v4-only servers.
- **NFSv4 defense verification** -- full defense matrix tested on NFSv4-only server: `subtree_check` blocks (NFS4ERR_STALE), `sec=krb5` blocks (no seeds), `sec=krb5:sys` defeated, `root_squash`/`all_squash` do not block escape.
- **Cross-protocol handle verification** -- confirmed NFSv3 handles work on NFSv4 and vice versa on dual-version servers.

### Changed

- **Probe output suppressed** -- "Probing inode N gen=M ..." lines moved to debug level. Use `-v` to see them. Seed and result messages remain visible.
- **`escape --all` results sorted** by handle quality score (compound UUID + real inode first, pseudo-root last).
- **Codebase audit** -- 10 refactoring commits: shared sideband helpers, unified shell command lists, `require_write!`/`get_fh!` macros in FUSE, shared test helpers, extracted `run_handle_checks`, NFSv4 connect helpers. 798 tests (up from 753).

## [1.1.0] - 2026-08-16

### Added

- **Unified escape engine** -- `EscapeProbe` trait and `find_escape_root()` algorithm in `src/engine/escape.rs`, shared by both the `escape` subcommand and the `escape-root` shell command. Supports 18 of 19 Linux filesystem types (ext2/3/4, XFS, BTRFS, ZFS, f2fs, JFS, NILFS2, ReiserFS, VFAT, NTFS3, UDF, bcachefs, SquashFS, EROFS, ISO9660; only tmpfs resists). INO32_GEN candidate table with 9 labeled entries, plus filesystem-specific constructors for ZFS, EROFS, NILFS2, bcachefs, UDF, ISO9660.
- **`escape --all` mode** -- acquires seed handles from MOUNT v3, MOUNT v1, and NFSv4 LOOKUP, runs the full escape against each, and reports every working root handle instead of stopping at the first.
- **NFSv4 handle escape path** (`find_escape_v4`) -- pure-NFSv4 escape when MOUNT is firewalled. Connects via PooledTransport, navigates to the export with component-by-component LOOKUP, and constructs root handles from the v4-acquired seed.
- **`exports` shell command** -- discovers sibling exports via LOOKUPP traversal of the NFSv4 pseudo-root (F-2.12 cross-export lateral access).
- **NFSv4 crate completion** -- all 8 phases of the NFSv4 completion plan implemented: all 37 ops fully typed with response decoders, 66 named status codes, stateful infrastructure (SETCLIENTID lifecycle, OPEN/CLOSE/LOCK state, crash recovery), domain types (`Nfs4FileInfo`, `Nfs4DirEntry`, `Nfs4FileType`), and a shell-ready `Nfs4Client` with 47 public methods (244 crate tests).
- **NFSv4 shell integration** -- `V4Ops: ShellOps` in `src/shell/v4.rs` integrates all 52 shell commands over NFSv4 with credential escalation via `try_with_escalation()`. NFSv2, v3, and v4 now share the full unified shell.
- **Auto-version detection** -- probes v3 -> v2 -> v4 when `--nfs-version` is omitted, using portmapper GETPORT + TCP NULL verification for v2/v3 and direct COMPOUND for v4.
- **F-2.11: NFSv4 LOOKUPP export escape** -- critical severity. LOOKUPP from a subdirectory export reaches the filesystem root, bypassing export boundaries without MOUNT.
- **F-2.12: NFSv4 LOOKUPP cross-export lateral access** -- high severity. LOOKUPP traversal through the pseudo-root reaches sibling exports.
- **F-5.10: pNFS flex-file layout security downgrade** -- medium severity. pNFS data servers may bypass NFSv4 security enforcement.
- **FUSE mount over NFSv2, v3, and v4** -- `NfsFuse` is now generic over `ShellOps` (`NfsFuse<O: ShellOps>`), supporting all three NFS versions with auto-detection when `--nfs-version` is omitted. Previously FUSE was hardwired to NFSv3 only. ShellOps gained FUSE-specific methods: `access`, `setattr`, `statfs`, `commit`, `with_credential`.
- **AUTH_DH (AUTH_DES) cryptographic sessions** -- full RFC 2695 implementation behind the `auth-dh` Cargo feature: Diffie-Hellman key exchange, 56-bit DES encryption, timestamp verification, `AuthDhSession` in `crates/onc-rpc-client/src/auth_dh.rs`. CLI flags `--auth-dh-netname` and `--auth-dh-pubkey` on the shell subcommand.
- **AUTH_SHORT credential replay** -- captures AUTH_SHORT opaque tokens from server reply verifiers and replays them as credentials. CLI flag `--short-token` on the shell subcommand.
- **Nfs2EscapeProbe** -- escape engine now supports NFSv2-only servers via a dedicated `Nfs2EscapeProbe` implementation, completing the v2/v3/v4 escape coverage.
- **F-2.11/F-2.12 analyzer checks** -- the analyzer now detects NFSv4 LOOKUPP export escape (F-2.11, Critical) and cross-export lateral access via pseudo-root (F-2.12, High) on every v4-capable export. Live-tested against 5 lab VMs.
- **Analyzer escape upgrade** -- `check_escape()` now delegates to `find_escape_root()` via `AnalyzerEscapeProbe`, covering all 18 escapable filesystem types instead of the previous 3 (ext4/XFS/BTRFS). Evidence strings include descriptive labels.
- **NFS_ACL client and F-5.14 analyzer check** -- POSIX ACL enumeration via program 100227 GETACL. Detects named USER/GROUP ACL entries that grant access beyond mode bits, revealing UIDs/GIDs invisible to standard analysis. Wire format verified against Linux `fs/nfsd/nfs3acl.c` and Solaris `nfsacl_prot.x`.
- **RQUOTA client and F-5.15 analyzer check** -- UID existence oracle via rquotad (program 100011). GETQUOTA v1 reveals which UIDs have disk activity (block/file counts), confirming UID existence without NFS operations. The `bsize` field leaks filesystem block size (ext4=4096, XFS=512, ZFS=1024), narrowing escape strategy.
- **Analyzer NFSv4 LOOKUP fallback** -- when NFSv3 MOUNT fails (image-backed filesystems, v4-only servers), the analyzer acquires handles via NFSv4 PUTROOTFH + LOOKUP and runs escape/handle/NFS_ACL checks through `AnalyzerV4EscapeProbe`. Previously these exports got zero analysis.
- **NFS defense guide** -- `docs/NFS_DEFENSE_GUIDE.md`, a comprehensive hardening guide with live lab test results covering export configuration, auth enforcement, and network-level controls.
- **Filesystem escape research matrix** -- `docs/research/FILESYSTEM_ESCAPE_MATRIX.md`, 335-line analysis of 23 Linux filesystem types with kernel source references, handle formats, root inodes, and generation check behavior.
- **Linux kernel NFS breakdown** -- `ref/linux-kernel/BREAKDOWN.md`, 3200-line function-level walkthrough of Linux 7.1.8 knfsd mapping every security-relevant kernel code path to nfswolf findings.

### Changed

- **Credential escalation deduplication** -- 9 copy-pasted 25-line escalation loops across v2/v3/v4 shell backends replaced by shared `CredCache` and `try_with_escalation()` in `shell/ops.rs`. Credential results are cached per-handle.
- **Version-agnostic shell dispatch** -- `ShellSetup`, `run_repl`, `connect_v2`/`connect_v3`/`connect_v4` replace 3 copy-pasted REPL setup blocks. `ShellArgs.nfs_version` changed from `u32` to `Option<u32>`.
- **`escape-root` uses cwd as seed** -- previously used `self.export_root` (pseudo-root on v4), now uses `self.cwd` so escape works from any directory.
- All 8 protocol crates bumped to v1.0.0.
- Standardized crate READMEs: centered headers, badges (CI, crates.io, edition, MSRV, license, docs.rs), nav links, API reference tables, ASCII dependency graph, protocol/codec coverage, safety sections.
- Removed `publish = false` from all crates; added `documentation` field (docs.rs).
- Fixed `readme` path: workspace-inherited readme resolved outside the package; now crate-local.
- Fixed provenance text for nfs-v2 and nfs-v4 READMEs (incorrectly said "Derived from Vaiz/nfs3"; NOTICE files say "Original NFSWolf work").
- Top-level README: added crates.io and docs.rs badges, `cargo install nfswolf` option, protocol crates table, WEPWolf in related tools.
- Scanner stores handles from MOUNT for cross-version testing; MOUNT v1 MNT runs per export.

### Fixed

- **Analyzer ext4 escape false negative** -- XFS-first candidate ordering caused ext4 exports to be misclassified; fixed candidate ordering.
- **IPv6 privileged-port binding** -- `onc-rpc-client` now binds to IPv6 addresses correctly when `--privileged-port` is used.
- **nfsstat3 Unknown(u32) catch-all** -- unknown NFS status codes no longer cause deserialization failures.
- **NFSv4 LOOKUPP pseudo-FS vs real-FS root** -- correctly distinguishes pseudo-root from filesystem root in LOOKUPP output.
- **clippy format_collect and needless_update** -- resolved CI-breaking clippy lints.
- **Non-ASCII em-dashes in source** -- replaced with ASCII `--` to pass the hygiene gate.
- **Unique NFSv4 client names** -- each `V4Ops` instance now generates a unique client name to avoid `NFS4ERR_BAD_SEQID` when multiple v4 sessions coexist.
- **FUSE errno mapping** -- `ShellError` is now attached to anyhow chains so the FUSE layer can extract the correct errno (EACCES, ENOENT, etc.) instead of returning EIO for every failure.

## [1.0.0] - 2026-08-08

### Added

- **NFSv4 escape via LOOKUPP** -- pseudo-filesystem traversal to the real filesystem root, bypassing export boundaries without MOUNT.
- **Handle acquisition matrix** -- MOUNT v1/v3 cross-version handle probing with pad/trim variants and per-variant GETATTR validation against both NFSv3 and NFSv2.
- **SECINFO_NO_NAME fallback** (op 52, RFC 5661) -- probes auth requirements on the pseudo-root when per-name SECINFO fails; WRONGSEC oracle detects per-path Kerberos enforcement.
- **OS fingerprinting** -- EXCHANGE_ID (op 42, RFC 5661) vendor/version strings decoded in the analyzer for server identification.
- **pNFS topology** -- GETDEVICEINFO/GETDEVICELIST enumerate pNFS data-server layout devices.
- **Per-path SECINFO probing** and xattr detection via FATTR4_SEC_LABEL (RFC 7862).
- **Golden vector tests** for MOUNT and portmapper wire types (round-trip encoding validation).
- **Protocol crates on crates.io** -- all 8 protocol crates published as standalone libraries.
- **Comprehensive auth flavor enumeration** -- the analyzer and scanner now discover and report all authentication types available on every export.
  - SECINFO GSS mechanism decoding: `rpcsec_gss_info` (OID, QOP, service level) is now parsed from NFSv4 SECINFO responses, distinguishing krb5/krb5i/krb5p directly from SECINFO instead of relying on MOUNT pseudo-flavors.
  - Scanner v4 SECINFO probing: NFSv4 pseudo-root entries now show auth flavors via per-entry SECINFO queries.
  - Scanner v3 MNT auth probing: every v3 export is probed via MNT to discover `auth_flavors` (RFC 1813 Appendix III), displayed in console and JSON output.
  - `AUTH_TOOWEAK` oracle (F-1.8): detects Kerberos enforcement at the NFS operation level when MOUNT accepts AUTH_SYS but GETATTR returns `AUTH_TOOWEAK` (RFC 5531 S8.3).
  - `AUTH_SHORT` session credential finding (F-3.9): warns when AUTH_SHORT (flavor 2) is advertised, since opaque session tokens are replayable from wire captures (RFC 1057 S9.2).
  - Unified `flavor_name()` function: single source of truth for flavor-to-name mapping across analyzer and scanner, covering all 19 IANA-assigned flavors.
  - `SecInfoEntry` struct in `nfs-v4` crate: carries GSS mechanism OID, QOP, and service level alongside the raw flavor number.
- **New analyzer checks** -- 6 new security findings using existing protocol crate infrastructure:
  - F-3.7: AUTH_DH advertised (cryptographically broken, RFC 5531 S14) -- detected in both MOUNT auth_flavors and NFSv4 SECINFO.
  - F-3.8: RPC-with-TLS supported (RFC 9289) -- AUTH_TLS NULL probe with STARTTLS verifier.
  - F-3.9: AUTH_SHORT session credentials advertised -- replayable without knowing original UID/GID.
  - F-4.6: Unrestricted chown via PATHCONF `chown_restricted=false` -- ownership hijacking risk.
  - F-5.7: Case-insensitive filesystem via PATHCONF `case_insensitive=true` -- Windows NFS / NTFS fingerprint.
  - F-5.8: Export root attributes leaked via AUTH_NONE GETATTR (RFC 2623 S2.3.2 automounter support).
  - F-1.8: NFS operations reject AUTH_SYS (Kerberos enforced at NFS layer via AUTH_TOOWEAK).
- **Complete IANA registries** -- all three RPC registries now have full coverage:
  - RPC program numbers: 1251 entries from the IANA CSV, replacing the previous 13-entry hand-curated table. Every assigned program in a portmapper DUMP is now decoded by name.
  - Auth flavor numbers: all 19 assigned values (AUTH_NONE through AUTH_TLS, plus legacy AUTH_KERB/AUTH_RSA/AUTH_NW/AUTH_SEC/AUTH_ESV/AUTH_NQNFS/AUTH_GSSAPI/AUTH_ILU_UGEN and pseudo-flavors AUTH_SPNEGO/krb5/krb5i/krb5p).
  - Auth status numbers: all 19 values (AUTH_OK through RPCSEC_GSS_UNKNOWN_MESSAGE, RFC 7861).
- **Scanner security notes** for sideband RPC programs -- NLM, NSM, RQUOTA, NFS_ACL, NIS (ypserv/ypbind), PCNFSD, rstatd, rusersd, yppasswdd, rexec, ypupdate, keyserv, ypxfrd, ttdbserverd, sadmind annotated with attack surface descriptions in console and JSON output.
- `AuthFlavor::Tls` variant and `RPCSEC_GSS = 6` in the `auth_flavor` wire enum (`onc-rpc-client`).
- `auth_flavors` field on `ExportEntry` and `V4ExportEntry` for scanner output.
- **Eight-crate workspace rename** -- all protocol crates renamed from `nfswolf-*` to vendor-neutral names: `nfswolf-xdr-derive` to `onc-xdr-derive`, `nfswolf-xdr` to `onc-xdr`, `nfswolf-rpc` to `onc-rpc-client`, `nfswolf-rpcbind` to `onc-rpcbind`, `nfswolf-mount` to `nfs-mount`, `nfswolf-nfs2` to `nfs-v2`, `nfswolf-nfs3` to `nfs-v3`, `nfswolf-nfs4` to `nfs-v4`. Portmapper and rpcbind extracted from `onc-rpc-client` into their own `onc-rpcbind` crate; MOUNT extracted into `nfs-mount`.

### Changed

- **NFSv2 on PooledTransport** -- all v2 code paths (shell, escape, brute-handle) now use the same `PooledTransport` infrastructure as v3, providing connection pooling, circuit breaker, stealth pacing, and SOCKS5 proxy support. Previously v2 used raw `DirectTransport` with no policy.
- **NFSv4 wire coverage** -- all 37 NFSv4.0 operations (ops 3-39) plus ILLEGAL (10044) are now representable as `ArgOp` variants. `CompoundBuilder` has typed methods for 13+ operations including SETCLIENTID, OPEN, EXCHANGE_ID, SECINFO_NO_NAME, GETDEVICEINFO, GETDEVICELIST. NFSv4.1 operations (EXCHANGE_ID op 42, SECINFO_NO_NAME op 52, GETDEVICEINFO op 47, GETDEVICELIST op 48) and NFSv4.2 security labels (FATTR4_SEC_LABEL, SecLabel4, RFC 7862) are supported.
- `parse_flavor()` in mount.rs now delegates to `AuthFlavor::from_u32()`, fixing a bug where krb5 pseudo-flavors (390003-390005) mapped to `Unknown` instead of `Gss`.
- `NfsMountClient::unmount()` is no longer gated behind `#[cfg(feature = "fuse")]` -- it is a basic MOUNT protocol operation used by the scanner for stealth cleanup.
- `auth_stat` enum extended from 8 to 19 variants (all IANA-assigned values).
- `AuthFlavor::from_u32()` classifies AUTH_SPNEGO (390000) as `Gss` and AUTH_TLS (7) as `Tls`.
- Removed stale dead-code suppression comment from main.rs.
- Updated CRATE-DESIGN.md: proxy bypass table, NFSv2 parity table, phase completion status, error taxonomy all reflect current state.
- Updated all markdown documentation: finding counts (47), test counts (543), shell command counts (52), crate README compilation fixes, NFSv4.md operation coverage.

### Fixed

- Three inline flavor-to-name match blocks (analyzer, scanner, mount) replaced by single `flavor_name()` function, eliminating naming inconsistencies ("RPCSEC_GSS(krb5)" vs "krb5" vs `Unknown`).

## [0.8.0] - 2026-07-28

### Added

- **Shell aliases** -- `download`/`upload` for `get`/`put`, `ll` for `ls -a` (full columns), `dir` for `ls`, `type` for `cat`, `del` for `rm`, `rename` for `mv`, `copy` for `cp`, `id` for `whoami`, `su` for `impersonate`. All aliases work across v2, v3, and v4 shells with tab completion.
- **NFSv4 local commands** -- `handle` (print current FH as hex), `lcd`, `lls`, `lpwd`, `lmkdir`, `history` now work in the v4 shell. Previously these were v2/v3-only.
- **NFSv2 identity change** -- `uid`, `gid`, `hostname`, and `impersonate` now work in the v2 shell by tearing down the TCP session and reconnecting with new AUTH_SYS credentials. Previously v2 identity was fixed at connect time.
- **NFSv2 default export** -- `nfswolf shell host --nfs-version 2` now defaults to mounting `/` when no export is specified, matching v3 behavior.
- **NFSv2 escape guards** -- the v2 escape path now checks `export_is_fs_root` (prevents false positives when the export already is the filesystem root) and includes the BTRFS subvolume sweep (previously v3-only).
- **Nfs2Error classification predicates** -- `is_permission_denied()`, `is_stale()`, `is_not_found()`, matching NFSv3's `Nfs3Fault` API.
- **Display impls** -- `NfsStat` (v2, RFC 1094 names) and `Nfs4Status` (v4, RFC 7530 names) now implement `Display`.
- `Nfs2Client::into_transport()` -- consuming accessor matching `Nfs3Client`.
- NFSv2 RPC call failures are now logged at `tracing::debug!` level, matching v3.
- `uid-spray --help` now documents the NFSv3 requirement (uses the ACCESS procedure).

### Fixed

- **Analyzer proxy bypass** -- per-export `Nfs3Client` instances now inherit `--proxy`, `--hostname`, and `--aux-gids` from the top-level configuration. Previously the per-export clients silently bypassed the SOCKS5 proxy and hardcoded `"nfswolf"` as the AUTH_SYS machinename.
- **Analyzer shared pool** -- a single connection pool is shared across all exports instead of creating a fresh pool per export.
- **Analyzer pagination** -- `check_nohide` and `check_symlink_preconditions` now iterate all READDIRPLUS pages instead of checking only the first page.
- **`cat` vs `get` credential gap** -- `read_chunk()` (used by `get`/`download`) now performs full credential escalation matching `read_file()` (used by `cat`). Previously `cat /etc/shadow` could succeed via auto-escalation while `get /etc/shadow` failed with `NFS3ERR_ACCES`.
- **NFSv4 `cat` binary corruption** -- replaced `String::from_utf8_lossy` with raw `stdout.write_all()`, matching v2/v3 behavior.
- **NFSv2 fattr data loss** -- `rdev`, `fsid`, and `used` (disk usage) are now mapped from the NFSv2 wire data instead of hardcoded to zero. `stat` on device nodes shows correct major/minor numbers.
- **Pool `blocking_lock` panic** -- `checkin()` now uses `try_lock()` instead of `blocking_lock()`, which panicked when called from within the tokio runtime (e.g. when an async task drops a `PooledConnection`). The shared-pool analyzer change exposed this latent issue.
- **Scan interrupted message** -- no longer double-counts NFS hosts as both "completed" and "with NFS".
- **Brute-handle inode truncation** -- warns when `--inode-start`/`--inode-end` exceeds u32 range instead of silently clamping.
- NFSv2 shell now warns when `--proxy`, `--delay`, or `--jitter` are ignored.
- NFSv4 tab completion no longer advertises write commands (`put`, `mkdir`, `rm`, etc.) that always fail.
- NFSv4 prompt now shows `gid` (matching v2 pattern).
- Replay hints (`# rerun: ...`) added to v3 and v4 shell connect paths (v2 already had one).

### Changed

- **Walker consolidation** -- four near-identical recursive walkers (`suid_scan_recursive`, `world_writable_recursive`, `secrets_recursive`, `find_recursive`) replaced by a single generic `walk_recursive()` with filter closures.
- **rwx dedup** -- extracted `format_rwx()` in `ops.rs`; both `mode_string()` and `format_mode()` call it instead of duplicating the bit-manipulation logic.
- `uid-spray` now shares a single connection pool between the sprayer and `lookup_path` instead of creating two independent pools.

### Removed

- Dead struct `RpcbindTime` (defined but never used; `gettime()` returns `u32` directly).
- Duplicate `Opaque::from_vec()` constructor (identical to `Opaque::owned()`).

## [0.7.0] - 2026-07-27

### Changed

- **Breaking (internal)** -- the NFS wire protocol is now owned in-tree, and the repository is a Cargo workspace of six library crates plus the binary. The `nfs3_client` and `nfs3_types` dependencies are gone, as is the `vendor/nfs3_client/` patch tree and the `[patch.crates-io]` block that pointed at it. `nfs3_server` remains a dev-dependency for the mock server used in integration tests. The absorbed code comes from [Vaiz/nfs3](https://github.com/Vaiz/nfs3), released into the public domain under the Unlicense; `NOTICE` records the file-level mapping.
- The stack is layered strictly, with no edges between the three version crates: `nfswolf-xdr-derive` (the `#[derive(XdrCodec)]` proc macro) and `nfswolf-xdr` (RFC 4506 codec) sit at the bottom, `nfswolf-rpc` (ONC RPC v2, portmapper, AUTH_SYS) above them, and `nfswolf-nfs2` (RFC 1094, 18 procedures), `nfswolf-nfs3` (RFC 1813, 22 procedures plus MOUNT v3) and `nfswolf-nfs4` (RFC 7530 COMPOUND) in parallel on top. Each version crate carries its own MOUNT protocol, because MOUNT v1 and v3 are defined in different RFCs and their handle types genuinely differ. All six are standalone libraries that cover more of their RFCs than the binary uses.
- The `RpcTransport` trait is the single seam between protocol and policy. Everything above it speaks in procedures and domain types; everything below it speaks in sockets, retries and timeouts. The libraries ship a policy-free `DirectTransport`; the binary supplies `PooledTransport`, which holds connection reuse, the circuit breaker, stealth pacing and deadlines in one place instead of a policy block repeated once per procedure.
- `nfswolf-nfs3` gained a domain API: methods take and return `FileHandle`, `FileAttrs` and friends rather than raw XDR, and report failures as `Nfs3Fault`, which separates "no answer from the server" from "the server answered and refused". Consumers no longer hand-build wire args or match `Nfs3Result`, which removed roughly 670 wire-type references and 190 result-match arms from `src/`.
- The four upstream workarounds this removes: the vendor patch that made `RpcClient`'s credential public for mid-session UID spraying, the `RawIoRef` borrow adapter that existed because `RpcClient` would not release its IO stream, the hand-rolled RPC prober that recovered `PROG_MISMATCH` version ranges upstream discarded, and the per-call timeout wrapper compensating for a receive path with no deadline. Credential swapping and version-range preservation are now simply how the code is written.
- The credential ladder is evidence-driven. It reads the mode bits the server already reported and the ownership carried by every `READDIRPLUS` reply, both of which arrive free with calls already made. When a target grants no "other" access, POSIX gives an identity that is neither the owner nor in the owning group no path to the file, so the service-account rungs are provably wasted RPC and are skipped; identities actually observed owning files on the export outrank guesses. Root keeps its rung regardless, because `no_root_squash` bypasses the check outright.
- The smol runtime backend that upstream offered was dropped during absorption; nfswolf is tokio-only.
- `make lint`, `check`, `test`, `test-matrix` and `doc` now pass `--workspace`, so the protocol crates are covered by the gate rather than silently skipped.

### Fixed

- `Opaque::unpack` sized its allocation directly from an attacker-chosen 4-byte length, so a single malformed reply could ask for up to 4 GiB before the read failed. This decoder handles every filename, symlink target, file handle and `READ` payload. It now allocates incrementally through the hardened reader (CWE-789). `RpcClient`'s reply buffer had the same shape, bounded only by the fragment header's 2 GiB mask, and is now capped at 8 MiB.
- The pooled MOUNT path dropped the AUTH_SYS credential and mounted as `AUTH_NONE`, which a `sec=sys` mountd refuses outright and which silently omitted `--hostname` from the server's logs. `NfsMountClient` now carries the credential through.
- A MOUNT authorization denial tripped the circuit breaker. Since the breaker is keyed on address, ten refusals on one unauthorised export would have written off every other export on that host. An authorization decision is not an outage and no longer counts as one.
- `RpcError::UnexpectedXid` was treated as a reusable connection error, but it means the reply stream is off by one; returning that connection to the pool wedged the slot permanently.
- `AuthSys::with_groups` dropped the primary GID, unlike `AuthSys::new`. Servers resolve group access from the supplied list, so callers passing an empty auxiliary set built credentials with no groups at all. Fixing it also removed two hand-rolled workarounds that had been compensating for it.
- `NfsConnection::health_check` had been weakened to an RPC `NULL` probe, which servers answer before any export check and which therefore stayed healthy across an `exportfs` reload. It is a `GETATTR` on the root handle again, with `NULL` only as a fallback.
- `uid-spray` was unusable at its defaults: the GID range defaulted to the full 0-65535 space, so a 61-UID sweep expanded to about 4 million probes and a bare invocation to 4.3 billion. GID now follows UID by default, with `--gid-start`/`--gid-end` to opt into the cross product and a `--max-attempts` ceiling.
- `--nfs-version 2` fell through to the v3 path and returned v3 results, which would read as evidence a server accepts v2. It is now refused explicitly; version detection in `scan` and `analyze` is unaffected.
- `AsyncRead::async_read_exact` looped forever when the peer closed the connection mid-message, because a `read` returning `Ok(0)` left the remaining-bytes slice unchanged. It now returns `UnexpectedEof`. `async_write_all` gained the matching `WriteZero` guard.
- `RpcClient::send_call` panicked rather than erroring on a message too large for a single RPC fragment: `u32::try_from` on the length would panic above 4 GiB, and `fragment_header::new` asserted above 2 GiB. Both now return `RpcError::WrongLength`.

### Removed

- Dead code that the workspace-wide `unused = "allow"` had been hiding: the unreferenced privilege helper, the pooled NFSv4 client (only the direct client was ever used), `ReconnectStrategy::ResetPerCall`, `PoolStats`, and the `AutoUidResolver`, whose nine steps turned out to be one never implemented, one already shipping as the `uid-spray` subcommand, one genuinely novel idea now folded into the credential ladder, and five duplicating the ladder outright.

## [0.6.0] - 2026-07-02

### Changed

- Standardized the CI/CD workflows, project scaffolding and release tooling.
- Set the LICENSE copyright owner.

## [0.5.0] - 2026-06-29

### Added

- `scan --auto-escape`: after discovery, automatically attempt an export escape (subtree_check bypass) against every discovered export path and print a ready-to-run `shell --handle` command for each filesystem root reached. Runs only on a complete scan, with bounded concurrency and a per-host timeout; honours `--proxy` and `--delay`/`--jitter`. The escape logic is shared with the `escape` subcommand via a single `find_escape` primitive.
- `analyze --json [FILE]`: optional file argument writes the JSON report to a file (matching `scan --json <FILE>`); with no value it still emits to stdout.
- NFSv4 shell honours `--aux-gids` (the shadow-GID trick now works in `--nfs-version 4` mode, including across mid-session `uid`/`gid`/`hostname` reconnects).

### Changed

- **Breaking** -- `scan`: the "additional ports to probe" flag is renamed `--nfs-port` to `--probe-port`. `--nfs-port` now means the single-value port override consistently across every subcommand, and `scan` folds it into its probe set instead of ignoring it.
- **Breaking** -- `convert`: `--format` is long-only; the `-f` short flag is removed (`-f` is the targets-file flag in `scan`/`analyze`).
- `shell`: removed the local `--uid`/`--gid` that shadowed the global `-u`/`-g`; the session now uses the global identity flags consistently, so `shell -u 0` works like every other subcommand.
- analyzer: dropped the unsound bind-mount (F-2.6) check and the tautological insecure-port (F-7.2) check (both produced false positives on well-configured servers); added a plaintext-transport check (F-3.1, Info); F-1.2 is now emitted when a forged non-root UID is honoured; F-4.1 (`no_root_squash`) and F-7.5 (`all_squash`+`anonuid=0`) are disambiguated; the world-writable/symlink check includes root-owned directories; duplicate F-1.3 findings are deduplicated.
- Circuit breaker: trips only on genuine transient transport outages (never on `NFS3ERR_ACCES`/`PERM`, nor on `FragmentedReply`), records connection-establishment failures so a dead host opens the breaker, and escalates the cooldown once per outage rather than per failure. Every RPC also carries a per-call timeout so a stalled server cannot pin a pool connection.
- NFSv2/NFSv4: NFSv2 raw RPC now uses a fresh AUTH_SYS stamp per call and feeds the circuit breaker; NFSv4 clients honour `StealthConfig`; both bound directory paging and XDR allocations against hostile servers; privileged source ports are used for raw NFSv2 RPC and MOUNT v1.
- FUSE: `read` loops on short reads (no more zero-filled gaps); `readdir` pages a directory to completion with a per-inode cache; `forget` bounds inode-map growth; device major/minor are encoded correctly in `mknod`.
- CLI: `analyze` resolves hostnames and IPv6 targets; `--nfs-port` and `--hostname` are threaded through the offensive subcommands; the connection pool re-stamps the requested credential (aux-gids/hostname) on checkout.

### Fixed

- Addressed roughly one hundred correctness, robustness, and protocol findings from a two-cycle security review: short-read/short-write loops in the shell and NFSv2 read paths, unbounded directory listings and in-memory reads, escape-handle byte-layout and root-confirmation correctness (fsid_type=7 length, XFS-root candidates, identity check against the export's own inode), wildcard/netmask export-ACL detection, and numerous smaller fixes. See the commit history for the full list.

### Security

- `shell get -r` now rejects server-controlled directory-entry names that contain a path separator or `..` before writing locally, preventing a malicious NFS server from escaping the chosen download directory (a zip-slip-class arbitrary local file write -- remote code execution when run under `sudo`).
- Report renderers and the live `analyze` console neutralize untrusted server data: terminal control/escape sequences, Markdown/CSV/HTML injection, and Unicode bidirectional / zero-width "trojan source" characters (CVE-2021-42574 class).
- Bounded every directory-listing and XDR allocation driven by an attacker-supplied length or count (memory-exhaustion DoS), and added per-call/per-host timeouts so an unresponsive server cannot hang the client.
- UDP RPC binds to the target's address family and accepts replies only from the address it sent to (drops spoofed responses).

## [0.4.0] - 2026-06-28

### Added

- `shell`: `tree [depth]` command -- recursively map a directory (default depth 3), always traversing hidden dot-directories (`.ssh`, `.aws`, `.bash_history` are exactly what you want on a security tool).
- `shell`: the prompt now shows `uid=<n> gid=<n>` and tracks mid-session `uid` / `gid` / `impersonate` changes.
- `brute-handle` reports a non-destructive writability hint per hit from advisory ACCESS bits (probed as uid=0 and the object's owner). It never writes to the server -- a handle is not itself read-only/read-write; the export's ro/rw flag and the credential decide.
- `access::WRITE_BITS` / `access::grants_write()` helpers in `proto::nfs3::types`.

### Changed

- `--help` groups the nine subcommands into Recon / Connect / Advanced / Utilities sections; commands are still invoked flat (`nfswolf scan ...`).
- `shell`: `get` now honours the auto-UID escalation ladder like `cat`, so `get /etc/shadow` succeeds where it previously failed with `NFS3ERR_ACCES`; `tree` escalates credentials to descend into root-only hidden directories.
- `brute-handle`: `--seed-handle` is now optional -- a bare `host:/export` target derives the seed handle by mounting the export (MNTPROC_MNT), matching `escape`. `--seed-handle HEX` remains an explicit override and a new `-e/--export` flag mirrors `escape`.
- `brute-handle`: candidate generation now fingerprints the seed (`--fs-type auto`, the default) and tries the same known-root candidates as `escape` (ext4 inode 2 / compound-UUID, XFS 128/64/32, BTRFS subvolumes) before the generic inode sweep. A hit is accepted on `NFS3_OK` *or* `NFS3ERR_ACCES`/`NFS3ERR_PERM`, so brute-handle now finds the same roots `escape` does (a root_squash'd root is a valid handle, no longer discarded).
- Docs: reconciled the finding count (39 findings, F-1.1 through F-7.6), RFC citation format (`§`), write-up severities, and CLI/command references across FINDINGS / ARCHITECTURE / README / CLAUDE; CONTRIBUTING MSRV is now 1.95.

### Removed

- `docs/scanning-module-plan.md` (the completed scan-rewrite plan); the `conn.rs` raw-RPC comments no longer reference the removed NLM/NSM clients.

## [0.3.1] - 2026-05-13

### Changed

- Scanner rewrite: new probe infrastructure using raw RPC record-marking to detect PROG_MISMATCH version ranges (RFC 1831 §13). Probes NFS NULL v2, NULL v3, and COMPOUND v4 over a single TCP connection per host. Reports confirmed protocol versions alongside a portmapper-derived "Hint" column showing the server-advertised version range.
- Scanner: MOUNT EXPORT and DUMP now run against the highest registered mountd version rather than attempting all three separately (mountd v1/v2/v3 serve the same data).
- Scanner: NFSv4 pseudo-root READDIR uses AUTH_SYS uid=0 instead of AUTH_NONE (servers reject anonymous access).
- Scanner: blank table columns are hidden dynamically -- a /24 scan against hosts with no NFSv2 will never show the "v2x" column.
- Scanner: "Mounts" column renamed to "Clients" (reflects that MOUNT DUMP returns connected client entries, not export counts).
- Scanner: "NFS Versions" column renamed to "Hint" and hidden entirely when all hosts already have confirmed version probes (the hint is redundant).
- Scanner: `--transport-udp` removed from global flags; replaced by `--scan-udp` on the `scan` subcommand only. Mutually exclusive with `--proxy` (UDP cannot traverse SOCKS5).
- Scanner: `--json <FILE>` and `--csv <FILE>` write output to files instead of stdout. JSON wrapper includes an `"interrupted"` field.

### Added

- Scanner: SIGINT (Ctrl+C) handling with partial result collection. Workers push results into shared state as they complete; on interrupt the CLI prints all hosts discovered so far, appends an interruption footer, writes partial JSON/CSV if requested, and exits with code 130.
- New `src/engine/scan_types.rs` module with serializable data types (`HostResult`, `NfsPortInfo`, `MountPortInfo`, `V4ExportEntry`, `PortReachability`, `VersionRange`) consumed by all output formats.
- New `src/proto/rpc_probe.rs` module with PROG_MISMATCH-aware RPC probing: `ProbeResult<T>` enum, `probe_nfs_versions_tcp()` for single-connection multi-version detection, `probe_nfs_null_udp()` for UDP fallback.
- `src/proto/mount.rs`: `list_exports_v1()` for MOUNT v1 EXPORT (raw RPC call, program 100005 version 1 procedure 5).

### Removed

- Global `--transport-udp` flag (replaced by per-subcommand `--scan-udp`).
- Global `--json` flag (replaced by per-subcommand `--json <FILE>` on `scan` and bool `--json` on `analyze`).

### Dependencies

- `nfs3_client` vendor updated to upstream HEAD `82e07b1` (Vaiz/nfs3 PRs #159/#161/#162). The only API-breaking change affecting nfswolf is `PortmapperClient::getport` now requiring an explicit transport protocol argument (`IPPROTO_TCP`/`IPPROTO_UDP` per RFC 1057 Appendix A). All four call sites updated. Multi-fragment RPC reassembly and `set_credential` vendor patches unchanged.

## [0.3.0] - 2026-04-29

This release adds three login-history readers to the interactive shell -- `last`, `lastb`, and `lastlog` -- so an operator who has reached an NFS-exported filesystem root (typically via `escape-root`) can decode `/var/log/wtmp`, `/var/log/btmp`, and `/var/log/lastlog` directly over NFS without staging them locally first. Parsing follows the canonical glibc `struct utmpx` (384 bytes) and `struct lastlog` (292 bytes) layouts and was cross-checked against util-linux 2.42 `login-utils/last.c`.

### Added

- Shell: `last [N]` decodes `/var/log/wtmp` and prints paired login sessions with full timestamps and durations. The state machine mirrors util-linux 2.42 `login-utils/last.c::process_wtmp_file()` -- USER_PROCESS pairs with DEAD_PROCESS on `ut_line`, sysvinit pseudo-records (`~`/`reboot`, `~`/`shutdown`, `~`/`runlevel`) are reclassified, and unmatched sessions are closed as `Crash` (next boot) or `Down` (clean shutdown / runlevel 0/6) per the same rules. Always-on full-time format and numeric IPs.
- Shell: `lastb [N]` decodes `/var/log/btmp` and prints failed-login attempts. Same `struct utmpx` parser as `last`.
- Shell: `lastlog` decodes `/var/log/lastlog` (uid-indexed 292-byte slots), maps UIDs to usernames via `/etc/passwd` from the same export, and prints one row per user that has actually logged in. When the classic flat file is empty or absent the command also probes `/var/lib/lastlog/lastlog2.db` (util-linux 2.42 default) and prints a `get` hint -- the SQLite database is left to offline tooling because pure-Rust SQLite would violate the project's no-C-deps rule.
- New module `src/util/utmp.rs`: pure-Rust binary parser for `struct utmpx`, `struct lastlog`, and `/etc/passwd`. Bounds-checked, panic-free, with seven unit tests covering record sizes, BOOT_TIME / USER_PROCESS layouts, partial-trailing-record handling, UID-indexed lastlog slots, and IPv4 address rendering. Spec-cited to util-linux 2.42, glibc `<bits/utmp.h>`, and `<bits/lastlog.h>`. Safe on every architecture supported by the project: the on-disk record sizes are fixed by the Linux ABI regardless of native `time_t` width.
- New shell helper `read_all_escalated()`: returns the full contents of a file handle after running the standard auto-UID escalation ladder. Required by the binary log readers because wtmp/btmp are typically `gid=43` (`utmp`); the helper transparently switches credentials on `NFS3ERR_ACCES`.

### Changed

- Shell `escape-root` now also rebases the session's notion of `/` to the constructed filesystem root. Absolute path lookups (`cat /etc/shadow`, `last`, `cd /`) walk from the underlying filesystem root rather than the narrow export the session originally MOUNTed through. Without this fix the new log readers couldn't reach `/var/log/wtmp` after an escape because the path was still resolved against the original sub-export.
- Crate metadata: expanded `description`, added `filesystem` to `categories`, added `[package.metadata.docs.rs]` with `all-features = true` and `--cfg docsrs` so docs.rs rebuilds are deterministic, and switched the `include` list to absolute (`/`-prefixed) paths to match the convention used by most well-curated Rust crates.
- README: added crates.io and docs.rs badges, and pointed the security-disclosure paragraph at the GitHub private security advisory channel rather than a `SECURITY.md` file.

### Verified against the lab

- Multiple Ubuntu 24.04 targets: 5 boot/shutdown sessions paired correctly; durations match wall-clock (a 4-day 17-hour 45-minute boot pairs with the matching `SHUTDOWN_TIME` record); 16 failed `lastb` entries showing both console (tty1) and `ssh:notty` attempts; `lastlog` correctly reports the file as empty.
- Target with getty-only wtmp: wtmp contains only `LOGIN_PROCESS` getty spawns, which util-linux's own `last` ignores per `last.c` lines 886-893; the new command produces the same "no completed sessions" outcome rather than synthesizing fake rows.

### Deferred

- Live state -- `ps`, `ss` / `netstat`, `who` / `w` -- is not reachable over NFS. The Linux kernel NFS server refuses to traverse onto procfs / sysfs / tmpfs even when `crossmnt` is set, so `/proc/<pid>/*`, `/proc/net/tcp`, and `/var/run/utmp` cannot be exported regardless of client behavior. This is enforced kernel-side and not in scope for any future release.
- `lastlog2` SQLite parsing. Pure-Rust SQLite readers all carry C dependencies (`rusqlite`, `sqlx`) and the project enforces a hard no-C-deps rule for the static-musl build target. Operators reaching a host that has migrated to `lastlog2.db` should `get` the file and read it offline with `sqlite3`.

## [0.2.0] - 2026-04-28

The headline change is a substantial CLI overhaul: the `attack` umbrella verb is gone, primitives that duplicated `shell` / `mount` were removed, and three offensive primitives (`escape`, `brute-handle`, `uid-spray`) have been promoted to top-level subcommands. The `export` subcommand was renamed to `convert`. Every subcommand now runs the full check matrix unconditionally -- the per-check toggles are gone -- and `--help` is grouped into seven sections on every subcommand. The scanner is faster and more resilient against half-open firewalls, and the FUSE driver is now feature-complete.

This is a breaking release. Scripts that called `nfswolf attack ...` or `nfswolf export ...` need updating; see the migration notes inline.

### Added

- New top-level subcommands: `nfswolf escape`, `nfswolf brute-handle`, `nfswolf uid-spray`. Replaces `nfswolf attack escape | brute-handle | uid-spray`.
- New top-level subcommand `nfswolf convert` that renders a JSON dump produced by `nfswolf analyze --json` into HTML / Markdown / CSV / TXT / console. The pipeline is now `analyze --json > results.json` then `convert -i results.json -f html -o report.html`. `convert` is safe to re-run because it does not touch the server.
- Unified positional `<TARGET>` parser shared by every subcommand that touches a single export. Accepts `host`, `host:/export`, or bracketed IPv6 (`[2001:db8::1]:/srv`). `--export` and `--handle` still work as flags; the parser rejects ambiguous combinations with a clear error.
- `--nfs-port` and `--mount-port` are now global flags (previously duplicated on `mount` and `shell`).
- Successful subcommand runs print a `# rerun: nfswolf ...` line on stderr that can be pasted back into the shell to reproduce the run. Suppressed by `--quiet` or `--json`.
- `--help` for every subcommand is now grouped into seven sections: Target / Identity / Permissions / Network / Stealth / Output / Behavior.
- Shell: `get -r` and `put -r` recursive directory transfer with `indicatif` per-directory spinners; `get --verify <sha256>` validates the downloaded file against an expected hash.
- Shell: `hostname <name>` command sets `auth_unix.machinename` mid-session to bypass hostname-restricted export ACLs (F-1.4 / F-3.3 precondition probe).
- Shell: SHA-256 of every downloaded file is printed for evidence chains.
- Shell: `--proxy socks5://host:port` tunnels every NFS connection through a SOCKS5 pivot. Inline CONNECT, no external crate.
- Global `--transport-udp` flag for single-shot UDP RPC probes (portmapper amplification measurement, NSM probes). Wiring into the scanner's portmapper queries is tracked as the next step in `tasklist.md`.
- FUSE: every `Nfs3Client` procedure is now wired through a `Filesystem` callback (lookup, getattr, setattr, access, readlink, mknod, mkdir, symlink, create, unlink, rmdir, rename, link, readdir, read, write, fsync, statfs). Auto-UID escalation runs on every callback and caches the resolved credential per inode.
- NFSv4 shell: `nfswolf shell --nfs-version 4` drops into a minimal NFSv4 shell (ls / cd / pwd / cat / get) using `Nfs4DirectClient` -- works against NFSv4-only servers where MOUNT and the portmapper are filtered.
- Scanner: `nfs4_reachable: bool` field in `HostResult`, set by a direct NFSv4 COMPOUND PUTROOTFH probe to confirm v4 even when portmapper is filtered (F-3.3).

### Changed

- Scanner: per-host TCP probes for ports 111 and 2049 now run concurrently via `tokio::join!`. A half-open firewall on one port no longer serializes the other.
- Scanner: every portmap / mount RPC call inside `scan_host` (`detect_nfs_versions`, `list_exports`, `mount`, `dump_clients`, `detect_nis`) is wrapped in `tokio::time::timeout(probe_timeout, ...)`. A stateful firewall that completes the TCP handshake on 111 but drops RPC payload can no longer stall a worker for the underlying client default.
- Scanner: per-host workers are panic-isolated. A single misbehaving target can no longer sink a multi-thousand-host sweep.
- `nfswolf mount(1)` now detaches into a daemon so the FUSE handler outlives the shell.
- `analyze`: every analysis now runs the full check matrix unconditionally. The only per-run knobs are `--test-read PATH`, `--test-read-uids`, `--test-read-gids`, and `--v4-depth`. `--test-read` defaults to `/etc/shadow` when no paths are supplied.
- `analyze`: dropped per-check toggles (`-A/--check-all`, `--skip-version-check`, `--no-exploit`, `--check-v4`, `--check-no-root-squash`, `--check-insecure-port`, `--check-nohide`, `--check-v2-downgrade`, `--check-portmap-amplification`, `--check-nis`, `--probe-squash`).
- `analyze`: dropped `--output FILE` / `--txt FILE`. The global `--json` flag now makes `analyze` emit a JSON array on stdout -- capture with shell redirection and feed to `nfswolf convert`.
- `scan`: dropped per-check toggles (`--fast`, `--no-rpc-enum`, `--check-portmap-amplification`, `--check-v2-downgrade`, `--check-nis`, `--check-portmap-bypass`). Every scan now runs the full check matrix unconditionally. The only knobs are concurrency, ports, and timeout.
- `mount`: dropped `--auto-uid`, `--allow-root`, `--suid`, `--dev`, `--allow-other`, `--elevate-perms`. The credential ladder, owner-bit elevation, suid/dev passthrough, and shared-mount visibility are always on -- this is a security toolkit, the goal is unobstructed access. `-e` short for `--export` was added.
- `shell`: dropped `--auto-uid`. The credential ladder is always on; the shell falls through to escalated credentials on every `NFS3ERR_ACCES`.
- `--export` consistently has `-e` as its short form on every subcommand that accepts it.

### Removed

- The `attack` parent verb is gone.
- Removed `attack read`, `attack write`, `attack upload`, `attack harvest`, and `attack symlink-swap`. `shell` (`get`, `put`, `get -r`, `put -r`, `cat`, `find`) and `mount` (regular filesystem tools) cover the same primitives with the same credential ladder.
- Removed `attack lock-dos` entirely. Lock-storm DoS was the only NLM-dependent feature; with it gone, the NLM and NSM clients (`src/proto/nlm/`, `src/proto/nsm/`), the F-6.1 NLM lock-attack analyzer check, and the portmapper helpers `detect_nlm` / `detect_nsm` are removed. F-6.2 / F-6.3 (grace-period DoS, SETCLIENTID state destruction) were never implemented and are documented as out of scope.
- Removed `attack v4-grace` (placeholder-only; no working implementation).
- Removed `src/engine/fs_walker.rs` (recursive walker used only by `harvest`) and the `CredentialManager` struct from `src/engine/credential.rs` (used only by removed attack modules). The `escalation_list` helper survives -- it is shared by `shell`, `mount`, and the three offensive subcommands.
- Removed inline `--escape` flag from offensive subcommands. To cross the export boundary, run `nfswolf escape` first and feed the resulting handle into `shell --handle HEX` or `mount --handle HEX`. The escape module is now the single entry point for export breakout.

### Fixed

- FUSE: `--elevate-perms` shift offset (now correctly copies owner bits to other; previously copied group bits, leaving 0700 unchanged). Behavior is now always-on.
- FUSE: `--nfs-port` being silently ignored when `--export` was used (was only honored with `--handle`).
- FUSE: `--proxy` not being passed to the connection pool, so `--handle` mounts now tunnel through SOCKS5.
- FUSE: server-side symlink resolution and the null-attr READDIRPLUS fix-up are always on (NetApp / nested-export workaround).
- Multiple small CLI bugs surfaced by live-server testing.

### Migration

- `nfswolf attack escape ...`        -> `nfswolf escape ...`
- `nfswolf attack brute-handle ...`  -> `nfswolf brute-handle ...`
- `nfswolf attack uid-spray ...`     -> `nfswolf uid-spray ...`
- `nfswolf attack read ...`          -> `nfswolf shell ... -c "cat <path>"` (or `get`)
- `nfswolf attack write ...`         -> `nfswolf shell ... -c "put <path>"` (with `--allow-write`)
- `nfswolf attack upload ...`        -> `nfswolf shell ... -c "put -r <dir>"`
- `nfswolf attack harvest ...`       -> `nfswolf shell ... -c "find /"` then `cat`
- `nfswolf attack symlink-swap ...`  -> `nfswolf shell ... -c "symlink ..."`
- `nfswolf attack lock-dos ...`      -> no replacement; out of scope
- `nfswolf attack v4-grace ...`      -> no replacement; out of scope
- `nfswolf export -i results.json -f html` -> `nfswolf convert -i results.json -f html`
- `nfswolf analyze --output report.html`   -> `nfswolf analyze --json > results.json && nfswolf convert -i results.json -f html -o report.html`

## [0.1.0] - 2026-04-17

First public release. Covers the full NFS attack path: recon -> enumeration -> analysis -> exploitation -> shell. For authorized security research only.

### Protocol support

- NFSv2, NFSv3, and NFSv4.0 over TCP with full XDR encoding
- AUTH_SYS credential injection with per-call stamp rotation to avoid duplicate-request-cache hits
- MOUNT, portmapper (DUMP / GETPORT), NLM4 lock procedures, and NSM stat/monitor
- NFSv4 COMPOUND operations: PUTROOTFH, GETFH, LOOKUP, GETATTR, READDIR, READ, SECINFO
- UDP transport for single-shot RPC probes (portmapper amplification measurement)
- SOCKS5 proxy support for all TCP connections
- Connection pool with per-(host, export, uid, gid) bucketing, LIFO reuse, and health eviction
- Circuit breaker with sliding-window failure tracking and exponential-backoff cooldown; permission denials do not trip the breaker during UID spraying

### Subcommands

- **scan** -- concurrent host and export enumeration across configurable CIDR ranges; detects NFSv2/v3/v4, supported auth flavors, and open portmapper/NLM/NSM services
- **analyze** -- automated security analysis against all 36 findings (F-1.1 through F-7.6); produces a risk-scored report
- **shell** -- interactive NFS shell with 35 commands, tab completion, and readline history; supports `get`/`put` with recursive (`-r`) directory transfer and SHA-256 verification; `hostname` spoofing to bypass hostname-restricted exports
- **mount** -- FUSE filesystem mount with spoofed AUTH_SYS credentials; exposes the remote export as a local directory
- **export** -- renders a prior analysis result in any of six output formats
- **attack** -- nine targeted attack modules:
  - `uid-spray` -- brute-force UID/GID pairs using the ACCESS oracle
  - `escape` -- construct file-handle escape payloads for ext4, XFS, and BTRFS
  - `read` -- read arbitrary files by inode using forged handles
  - `write` -- write files as any UID without `no_root_squash` mitigation
  - `harvest` -- recursive secret pattern matching across an export tree
  - `brute-handle` -- inode-range handle brute-force with STALE/BADHANDLE oracle discrimination
  - `lock-dos` -- NLM4 lock-storm denial-of-service
  - `symlink-swap` -- TOCTOU symlink substitution attack
  - `v4-grace` -- NFSv4 grace-period state disruption

### Security analysis

- 36 findings across seven categories: credential spoofing (F-1.x), export escape (F-2.x), network (F-3.x), privilege escalation (F-4.x), enumeration (F-5.x), locking (F-6.x), and policy misconfiguration (F-7.x)
- Every finding references the authoritative RFC section and includes severity, detection method, and a detailed write-up
- Auto-UID resolution: nine-step strategy that tries NFSv2 (no root_squash negotiation), NFSv3 ACCESS oracle, and UID 0/65534/1000 before falling back to spray

### File handle engine

- OS and filesystem fingerprinting from handle structure (Linux ext4, XFS, BTRFS, Windows, FreeBSD)
- Escape handle construction targeting inode 2 (ext4 root), XFS inode 128, and BTRFS subvolume UUID layouts
- BTRFS compound-UUID escape with subvolume enumeration
- Windows handle signing detection (HMAC presence / absence)
- Shannon entropy analysis for handle classification

### Output and reporting

- Six report formats: ANSI-colored console, HTML (self-contained), JSON, CSV, Markdown, plain text
- Risk scoring: weighted sum across finding severities
- `--output` flag on `export` selects format; all formats accept the same `AnalysisResult` input

### Releases

- Pre-built binaries for Linux x86\_64 (musl static, glibc+FUSE), Linux arm64 (musl static, glibc+FUSE), Windows x86\_64 (MSVC, GNU), Windows arm64 (MSVC), macOS arm64, macOS x86\_64, and macOS universal
- `SHA256SUMS` file with cosign keyless signature (`SHA256SUMS.sig`) for every release
- SLSA build provenance attestations for every binary via `actions/attest-build-provenance`

[Unreleased]: https://github.com/StrongWind1/NFSWolf/compare/v1.3.1...HEAD
[1.3.1]: https://github.com/StrongWind1/NFSWolf/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/StrongWind1/NFSWolf/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/StrongWind1/NFSWolf/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/StrongWind1/NFSWolf/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/StrongWind1/NFSWolf/compare/v0.8.0...v1.0.0
[0.8.0]: https://github.com/StrongWind1/NFSWolf/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/StrongWind1/NFSWolf/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/StrongWind1/NFSWolf/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/StrongWind1/NFSWolf/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/StrongWind1/NFSWolf/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/StrongWind1/NFSWolf/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/StrongWind1/NFSWolf/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/StrongWind1/NFSWolf/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/StrongWind1/NFSWolf/releases/tag/v0.1.0
