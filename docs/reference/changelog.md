# Changelog

All notable changes to nfswolf are documented here. Versions follow [Semantic Versioning](https://semver.org/). Each release is cut locally with `make cut-release VERSION=X.Y.Z` and published via signed tag.

---

## Unreleased

**Pipelined shell transfers, NFSv4 correctness fixes, and network flags honored everywhere. The next release is 2.0.0 because of breaking `nfs-v4` and `nfs-v3` library API changes.**

- Keep 16 calls in flight in the shell's tree commands (`find`, `tree`, `grep -r`, `get -r`, `put -r` and the scans), 32 to a server whose replies take 5 ms or more, with output in the same order as before: `find` over 1,011 directories with a 10 ms round trip takes 0.6 s instead of 10.7 s on NFSv3 and 32 s on NFSv4.2
- Search files as they are read in `grep`: a binary costs one READ, memory does not grow with the file, and a file over 256 MiB is searched instead of skipped
- Transfer whole trees at once in `get -r` and `put -r`, read the local file as it is sent in `put`, and create NFSv4 files in parallel (`put -r` of 10,000 files over NFSv4.2 with a 10 ms round trip: 270 s to 23 s)
- List directories in pages of the size the server prefers and, over NFSv4, in one round trip for a directory that fits in a page; look up the entries of NFSv2 and READDIR-only listings 16 at a time
- Fix multi-second stalls after about twenty shell commands in a row: a reserved source port in TIME_WAIT is bound again (`onc-rpc-client` sets `SO_REUSEADDR` in `connect_with_port`)
- Make `--delay` and `--jitter` hold the shell to one call in flight; transfers used to send several per delay period
- Report on stderr how many files or directories a tree command could not read, where they were skipped silently; `get -r` and `put -r` go on past them
- Add `Nfs3Client::with_dir_page_size` to `nfs-v3` and `Nfs4Client::list_dir_around` to `nfs-v4`
- Add NFSv4.1 and 4.2 to the `nfs-v4` library, with one `Nfs4Client` for all three minor versions: sessions with slot tables and recovery, backchannel callbacks, delegations, pNFS layouts (files, flexible files, block, SCSI, objects), server-side copy and clone, sparse files, space reservation and extended attributes
- Add `--nfs-version 4.1` and `4.2` to `shell` and `mount`: the session is opened, kept alive and closed by the tool, shared by every identity the credential ladder tries, and detected automatically on a server that has no NFSv4.0 (Windows Server)
- Fall back to an NFSv4.1 session in the NFSv4 probes of `scan`, `analyze` and version detection when a server has no NFSv4.0, so its pseudo-filesystem exports and NFSv4 findings are no longer missed; the SECINFO_NO_NAME and GETDEVICELIST probes now run in a session, as the protocol requires
- Open files by handle in an NFSv4.1 or 4.2 session when a server refuses the anonymous stateid (`NFS4ERR_LOCKED`), so `cat`, `get` and the FUSE mount read from servers with mandatory share reservations
- Add SSV state protection to `nfs-v4`: subkey derivation, `SET_SSV` digests in both directions, and the SSV mechanism's integrity and sealed tokens
- Add calls from server to client to `onc-rpc-client`: the `CallbackService` trait, answered by `DirectTransport`, and `MuxTransport` for concurrent calls and callbacks on one connection
- Sanitize server-supplied names, link targets, export paths and mount-table entries before printing them, in the shell, `scan` and `escape`
- Refuse `\` and `:` in a downloaded name on Windows, where `get -r` could otherwise write outside its directory
- Fix F-7.3, which could not fire against Linux knfsd: mount points arrive in READDIRPLUS without a handle and are now looked up; F-4.4 and `escape`'s child seeds gain the same entries
- Record the checks of `analyze` that reached no verdict (`untested` in JSON, `Not tested` in the reports) instead of leaving their findings out silently
- Resend on `NFS3ERR_JUKEBOX` in the pooled transport for every subcommand, for the requests that are safe to send twice; `RpcTransport::call_checked` carries the predicate
- Classify escape probes by status instead of error text (an NFSv4 denial was never recognised), and stop reporting `root_squash`, "read-only" or "access denied" from a failed call
- Make `escape`'s WebNFS and `NFSPROC_ROOT` seeds connect without MOUNT, and send a real multi-component LOOKUP in the NFSv2 public-handle check
- Carry file names and link targets as bytes from the wire to the shell and the FUSE mount, over NFSv2, NFSv3 and NFSv4: the shell lists names in printable ASCII with `\xNN` for every other byte, so a name that is not UTF-8 is no longer lost and names that draw alike are listed apart
- Name files saved by `get` and `get -r` by the remote name's bytes on Unix, and by a percent-encoded name elsewhere that no reserved character or device name survives
- Breaking (`nfs-v2`): names and link targets are `Vec<u8>` in the wire types, and `readdir` returns `DirPage` with the `eof` flag; add `list_dir`, `write_all`, `readlink_raw`, `Nfs2SetAttr::UNCHANGED`, `Timeval::server_time` and `Nfs2FileAttr::is_fifo`
- Breaking (`nfs-v4`): every `component4` and `linktext4` is `Vec<u8>`; `CreateType4::LnkRaw` is removed; add `readlink_raw`, `list_dir_raw`, `listxattrs_raw` and `raw_name` on `Nfs4DirEntry`
- Fix NFSv2 over FUSE: `touch` set times to 1970, a truncate past 4 GiB was reported as done, a FIFO was listed as a character device 255:255, and device numbers past 255 were misread
- Tell a refusal by its status in the NFSv2 and NFSv4 credential ladders, not by the error text
- Fix F-7.2 being tested on a server's first export only (the probe rebound source port 1024), F-2.11 firing on every Linux export for climbing the pseudo-filesystem, F-3.4 being decided by a probe that read any failure as acceptance, F-3.8 missing NFSv4-only servers, and F-1.8 never reaching the servers that answer `AUTH_TOOWEAK`
- Record every `analyze` check that ends without a verdict, not only three of them
- Fix `scan` pinning its MOUNT client to a UDP-registered port when the portmapper answers over UDP only, which lost the export list on some runs
- Rewrite Unicode bidirectional controls, zero-width characters and line separators in everything printed from a server, so a name cannot be drawn as another
- Try the absolute and native path forms of a WebNFS multi-component LOOKUP (RFC 2054 Section 6.1) when the public handle answers
- Run the `nfs-v2` client end to end against an in-process NFSv2 server that checks requests and replies against the XDR of RFC 1094
- Refuse a file over `nfs-v2`'s `read_file` limit when its size is first reported, not after reading 256 MiB of it
- Check every `nfs-v2` encoding against the XDR of RFC 1094; bound NFSv2 tab completion against a server that never ends a listing
- Check every `nfs-v3` and `nfs-mount` encoding against the XDR of RFC 1813 and RFC 1094 Appendix A, run the NFSv3 client end to end against an in-process server, and add live tests (`NFS_TEST_HOST`, `NFS_TEST_EXPORT`) that pass against Linux knfsd and, reading only, against Windows Server
- List a directory with READDIR when an NFSv3 server answers READDIRPLUS with `NFS3ERR_NOTSUPP`, and start a listing over once after `NFS3ERR_BAD_COOKIE`
- Report `brute-handle` probes that got no verdict instead of counting them as misses, stop a sweep after 16 in a row, and bound the directory loops of `analyze`'s F-7.3 and F-4.4 checks
- Keep the NFS status of a failed NFSv3 READ, listing or MKNOD so FUSE answers its errno, and tell a refusal by the status and not by the error text
- Breaking (`nfs-v3`): `mknoddata3::Other(ftype3)` replaces `default`, `path_conf` returns `PathConf`, `set_attrs` returns the new attributes, `commit_range` returns the write verifier, directory entries gain `raw_name`
- Add `create_file_guarded`, `create_file_exclusive`, `make_node`, `list_names_page`, `set_attrs_guarded` and `read_link_raw` to `nfs-v3`; names are accepted as bytes
- Move the XDR interpreter of the conformance tests into `xdr-oracle`, an unpublished workspace crate shared by `nfs-v4`, `nfs-v3` and `nfs-mount`
- Check every `nfs-v4` encoding against the XDR published in the RFCs, run the client end to end against an in-process NFSv4 server, and add live tests (`NFS_TEST_HOST`) that pass against Linux knfsd in NFSv4.0, 4.1 and 4.2 and Windows Server in NFSv4.1: state, locks, delegation recall, directory delegations, `CB_OFFLOAD`, sparse files, extended attributes, server-side copy and clone, pNFS input and output through flexible-files layouts, block and SCSI layouts, and layout recall
- Decode the flexible-files layout and device address the Linux server sends, whose declared lengths are a few bytes off what it writes
- Queue a recall once in `nfs-v4`'s `CbState` however often the server repeats it (the Linux server sends `CB_LAYOUTRECALL` again every 10 ms until the layout is returned)
- Encode as well as decode the bodies that differ by layout type in `nfs-v4`: LAYOUTCOMMIT and LAYOUTSTATS updates, LAYOUTRETURN bodies, layout hints and `LAYOUT_WCC` (RFC 9766)
- Add placement arithmetic for every pNFS layout type: block and SCSI volume topologies (slices, concatenations, stripes) resolved to a device and an offset on it, read and write extents told apart for copy-on-write, object-layout striping, mirroring and RAID 0, 4, 5 and PQ (RFC 5664), every mirror of a flexible-files stripe, and a file layout checked against its device
- Check callbacks against what the client holds in `nfs-v4`: a recall has to match a delegation's file handle, or a layout's type, I/O mode, byte range and stateid; CB_SEQUENCE keeps to the backchannel's negotiated operation count and reply sizes and answers a retry it did not cache with `NFS4ERR_RETRY_UNCACHED_REP`; a callback in a minor version the client does not speak gets `NFS4ERR_MINOR_VERS_MISMATCH` before its operations are decoded
- Carry delegated timestamps (RFC 9754) in `nfs-v4`: `CB_GETATTR` reports them, `delegreturn_with_timestamps` sets them in the COMPOUND that returns the delegation, and `OpenArguments4` says what the server supports
- Add to `Nfs4Client`: SETCLIENTID and SETCLIENTID_CONFIRM as separate calls, `update_callback`, referral and migration helpers (`lookup_referral`, `get_fs_locations_guarded`, `ack_lease_moved`), `update_exchange_id`, `destroy_session`, `reclaim_complete_fs`, a COMPOUND tag (`compound_with_tag`), trunking checks on `ExchangeIdReply`, and a `CompoundBuilder` method for every NFSv4.1 and 4.2 operation
- Add `Nfs4Error::SetattrPartial` (the attributes a failed SETATTR did set), `ClientIdInUse` (the address that holds the client ID) and `LayoutTryLater` (whether the server will say when a layout is available); `nfs_status()` and the classification predicates see through all three
- Recover a lost NFSv4.1 session with CREATE_SESSION on the client ID already held, asking EXCHANGE_ID again only when the server has forgotten it, and keep the session when DESTROY_SESSION is refused with `NFS4ERR_BACK_CHAN_BUSY`, `NFS4ERR_CB_PATH_DOWN` or `NFS4ERR_DELAY`
- Work out an operation's minor version from its arguments as well as its number (`ArgOp::min_minor_version`, `OpenRequest::min_minor_version`): attributes from 56 need NFSv4.1 and from 77 NFSv4.2, as do the delegation-timestamp want bits and the extended-attribute ACCESS bits
- Stop NFSv4 READDIR and LISTXATTRS paging on a cookie already seen, and ask LISTXATTRS again with a larger buffer on `NFS4ERR_TOOSMALL`
- Breaking (`nfs-v4`): operation arguments are typed (`Stateid4`, `StableHow4`, `Verifier4`, `CreateHow4`, `LayoutType4`); `reclaim_open` takes the open being reclaimed; `test_lock` takes the lock-owner to ask as and returns the conflicting lock instead of failing; a denied lock is `Nfs4Error::Denied` with its holder; `CompoundBuilder::exchange_id` takes the verifier; `OpenState` gains `rflags`, `cinfo` and `attrset`, and `Nfs4DirEntry` gains `rdattr_error`
- Fix a failed NFSv4 SETATTR and a denied LOCK or LOCKT being reported as an RPC decoding error instead of the server's status
- Fix NFSv4 attribute decoding stopping at `supported_attrs`, and the block count of a write delegation's space limit
- Fix reclaiming an NFSv4 open after a server restart always claiming read access
- Fix `onc-rpc-client` failing a call when the server sent a call of its own on the connection
- Stop sending an NFSv2 GETATTR for every handle variant during handle probing; nothing used the answer
- Pipeline shell `get`, `put`, `cp` and their `-r` forms: several READs or WRITEs in flight, the server's advertised transfer size, and `UNSTABLE` writes plus one COMMIT checked against the write verifiers
- Read `cat`, `grep`, `last`, `lastb` and `lastlog` through the same pipelined engine
- Pipeline NFSv2 transfers at 8 KiB with 16 calls in flight; the NFSv2 shell now shares the session's connection pool and credential
- Keep up to 16 idle pooled connections per identity; set `TCP_NODELAY` on RPC connections
- Randomise the privileged-port binding start offset so concurrent connections spread across the 300-1023 range, including MOUNT connections
- Probe escape candidates up to 4 at a time (falls back to sequential with stealth pacing)
- Score escape handles by squash mode, so `no_root_squash` handles rank above `all_squash` ones
- Fix `put` over a larger existing file keeping the old tail (the create step now truncates)
- Fix NFSv2 `put` sending 64 KiB WRITEs, over the protocol's 8 KiB limit
- Fix NFSv4 attribute numbering from attribute 51 on, which misreported ctime and mtime
- Fix CALLIT relay hanging indefinitely when the portmapper does not respond (10 s timeout)
- Fix process abort on a forged element count in the NFSv4 GETATTR/READDIR and CALLIT MOUNT v3 decoders
- Fix NFSv4 open-owner and lock-owner seqid handling; the shell re-establishes a session the server refuses with `BAD_SEQID`, `STALE_CLIENTID` or `EXPIRED`
- Fix NFSv4 whole-file helpers, the SETCLIENTID verifier, and the handles in `readdir_plus`
- Fix NFSv2 `root()`, oversized RPC reply handling, credential restore on cancelled calls, and hex input parsing
- Breaking (`onc-rpc-client`, `nfs-mount`, `nfs-v3`): add `Unknown(u32)` to `auth_stat`, `auth_flavor`, `ftype3`, `mountstat3` and `nfs_v3::FileType` so unlisted values decode
- Fix circuit breaker window accounting, stop counting a MOUNT refusal as a transport failure, and decode login records as little-endian
- Honor `--rpc-port`, `--mount-port`, `--nfs-port` and `--privileged-port` on every portmapper query and pooled NFS connection; `analyze` honors `--nfs-port`, `--rpc-port`, `--skip-rpc`, `--skip-mountd` and `--timeout`; shell and mount version detection honor `--rpc-port`, `--skip-rpc` and `--timeout`
- Send the `analyze` rquota lookup through `--proxy`
- Present the global AUTH_SYS identity on `scan`'s MOUNT MNT instead of AUTH_NONE, and honor `--privileged-port` there
- Show `verifier` in the shell help on NFSv4
- Fix F-5.9 never firing on servers that speak NFSv4.1, where EXCHANGE_ID replaces the fingerprint the check keyed on
- Correct the `shell --short-token` help, which pointed at an analyzer probe that does not exist
- Give `--timeout` per-subcommand defaults: scan 3000 ms, analyze 5000 ms, shell/mount version detection 2000 ms
- Make `--skip-rpc` mean no portmapper traffic in any subcommand (NFS on `--nfs-port` or 2049; MOUNT on `--mount-port` or the well-known ports 2049 and 20048)
- Remove `analyze --v4-depth`, which was accepted but never used
- Make `analyze` read-only by default; `--allow-write` runs the squash probes (F-1.2, F-4.1, F-7.5), and every report says whether they ran
- Send `--aux-gids` with every credential: escalation rungs, shell `uid`/`gid`/`su`, and the FUSE ladder dropped them
- Escalate shell LOOKUPs per path component, so `cd` and `cat` get through a directory the identity cannot search
- Search UIDs and GIDs separately in the credential ladder: every rung claims the file's group, the operator's groups and the observed groups (up to 16)
- Feed the owners seen in READDIRPLUS listings and LOOKUP replies to the ladder; show the supplementary groups in `id`
- Recognize AWS Storage Gateway File Gateway, NetApp ONTAP WAFL and Amazon EFS handles in `decode`; fingerprint ZFS on Linux knfsd and decode its `zfid_short_t` fileid
- Analyze a flat-namespace NFSv4 server (Amazon EFS) as a single `/` export, and confirm NFSv4 directly when the portmapper reports no versions
- Retitle F-5.10 "Non-Linux NFS server detected": NetApp ONTAP reports the same microsecond `time_delta` as Solaris
- Fix `escape` labelling root-squashed exports as no_root_squash: the squash probe claimed the shadow group, which root_squash keeps
- Send the RFC 9289 AUTH_TLS probe for F-3.8 (empty AUTH_NONE verifier) and require the STARTTLS token in the reply; keep that verifier in `RpcClient::reply_verf`
- Put the quota type before the id in RQUOTA v2 GETQUOTA (F-5.15 group probe)
- Count AUTH_DH timestamps from the Unix epoch (RFC 2695), not March 1, 1970
- Stop reporting F-7.1 for exports found through the NFSv4 pseudo-FS, which carry no host list; JSON gains `hosts_known`
- Fix F-2.12 reporting an export's own ancestor as a sibling; check every level on the way to the pseudo-root
- Recognise unsigned Windows NFSv3 export-root handles (F-2.3), ONTAP handles below a volume root, and stop reading FSID_UUID8 handles as ZFS
- Test the RFC 5661 pNFS bits in the EXCHANGE_ID fingerprint, and limit the NFSv4 pseudo-FS walk by depth and directory count separately
- Use `--hostname` in every AUTH_SYS credential the analyzer, scanner, `uid-spray`, `brute-handle` and `escape --read-shadow` build
- Let `get` stream files over 256 MiB; stop only 256 MiB past the size GETATTR reported
- Read `scan -f FILE` whatever the file is called
- Keep reading in FUSE until the requested size or EOF; create FIFOs and sockets as themselves in FUSE `mknod`
- Keep writing in FUSE until the kernel's whole buffer is on the server, instead of answering with a short server count
- Cap each FUSE WRITE at the server's advertised transfer size: a 1 MiB write reset the connection on a server that takes less
- Fix `ln -s` reporting EIO, device numbers reading back wrong, and EIO instead of EACCES for a file no identity can read, all on the FUSE mount
- Send timestamps in NFSv4 SETATTR, so `touch -d` works on an NFSv4 mount
- Decode `rawdev` over NFSv4, so device nodes keep their major and minor numbers; answer ENOTSUP, not EIO, for `mknod` on an NFSv2 mount
- Let non-root users `mount`: owner-only and `nosuid,nodev` through `fusermount3`; a root mount stays open to every local user with suid/dev passthrough
- Drop `default_permissions` and owner-bit elevation from the FUSE mount: every request reaches the credential ladder, and `ls -l` shows the server's modes
- Build `mount` on `fuser` 0.23; pin the build toolchain to Rust 1.101.0 (MSRV stays 1.100)
- Drop the `fuse` and `auth-dh` Cargo features from the binary: every build is the whole tool, the static musl binaries now include `mount` and AUTH_DH, and `mount` is compiled for Linux only
- Keep `/ [escaped]` out of shell paths, skip symlinks in `world-writable`, and say that `root` is NFSv2-only on v3/v4 sessions
- Honor stealth delays before UMNT and between version probes in `scan`, unmount the MOUNT v1 entry the escape handle probe leaves, and retry the NFSv4 pseudo-root with AUTH_NONE when AUTH_SYS cannot list it
- Wrap NFSv4 seqids to 1, not 0; count space attributes in `Fattr4Decoded::is_empty`; cap `onc_xdr::vec_with_capacity` at 1 MiB of memory
- Report F-5.9 at Low, matching the findings catalog
- Confirm `uid-spray` hits with a real READ or READDIRPLUS
- Run CI tests, clippy and rustdoc across the whole workspace, and the MSRV check on the MSRV toolchain
- Breaking (`onc-rpc-client`, `auth-dh`): the DES helpers take the key, block and IV by value
- Accept `analyze --json -` for stdout
- Document `# Errors` and `# Panics` on the library crates' public API, and enforce `doc_markdown`, `missing_errors_doc` and `missing_panics_doc`
- Compile items only `mount` uses out where `mount` is not built, and fix the code behind nine kinds of lint expectation instead of suppressing them
- Breaking (`nfs-v4`): `LockState` gains `seqid`, `Nfs4Client::unlock` takes `&mut LockState` and no session, `Fattr4Decoded` gains `filehandle`, `maxread`, `maxwrite` and `rawdev`, `Nfs4FileInfo` gains `rawdev`
- Breaking (`nfs-v3`): `WriteAck` gains `verifier`
- Add `#[xdr(other)]` open enums, `AsyncWrite::async_flush`, `Nfs4Client::transfer_limits`, capped NFSv3 listing and read helpers, and `TooLarge` errors in `nfs-v2` and `nfs-v4`
- Deprecate `Nfs4Session::next_seqid` and `nfs_v3::CreateMode`
- Compile every crate README as a doctest and fix the examples, none of which compiled
- Restructure the README, add a `clean` usage page, align the findings catalog with the analyzer, and make every docs page pass vnu and pa11y WCAG 2 AAA (checked in CI)
- Remove four orphaned source files left over from the `nfs-mount` extraction

## v1.3.1 (2026-11-07)

**Mount list cleanup subcommand.**

- Add `nfswolf clean` subcommand for removing advisory rmtab entries from NFS servers (`showmount -a` cleanup)
- Two modes: `--list` to inspect the mount list (MNTPROC_DUMP), bare invocation to drain your entries
- Drain strategy: UMNTALL first, then looped per-export UMNT to decrement reference counts (v3 + v1)
- Stall detection bails when only other clients' entries remain (Linux mountd matches by source IP)
- Add UMNTALL methods to `NfsMountClient` (MOUNT v3 and v1)
- New "Stealth" command category in `--help`

## v1.3.0 (2026-11-02)

**Observability, progress bars, and documentation overhaul.**

- Wire `-v`/`-vv`/`-vvv` verbosity flags to the tracing subscriber for runtime log control
- Log every RPC call at debug level across all network-facing functions
- Add verbose instrumentation across all subcommands (scan, escape, brute-handle, uid-spray, analyze)
- Add progress bars with `indicatif` to all long-running subcommands (escape, scan, brute-handle, uid-spray)
- Add progress indicators to shell scans and file downloads
- Gate `status_*` output on `--quiet` in all subcommands
- Demote recovery-path `tracing::warn` to `info` to reduce noise at default log level
- Resolve clippy 1.98 lints
- Restructure documentation site: add features page, reorganize navigation
- Rewrite README around the attack path with verified output examples
- Bump `tabled` from 0.21.0 to 0.22.0
- Pin all GitHub Actions to latest SHA for reproducibility

## v1.2.0 (2026-08-17)

**Scanner redesign, escape pipeline rewrite, and offline handle decoder.**

- Rewrite `escape` subcommand as a seven-phase pipeline: gather seeds from all protocol versions (MOUNT v3, MOUNT v1, NFSv4 LOOKUP, pseudo-FS walk, upward traversal), construct candidates, probe across versions with credential escalation, dedup/filter, rootfs detection, score/annotate, report
- Add `--fast` mode for single-export quick escape (~10-80 RPCs), shared by `scan --auto-escape` and `shell escape-root`
- Add `--json`, `--read-shadow`, and `--all-handles` flags to `escape`
- Add 5 new handle sources for comprehensive seed gathering in escape pipeline
- Sort escape results by quality, best candidates first
- Annotate escape handles with plain-English analysis and security assessment
- Redesign scanner around a 3-phase pipeline with parallel port probing via `tokio::join!`
- Add `--rpc-port`, `--skip-rpc`, `--skip-mountd`, and `--probe-port` scanner flags
- Add `nfswolf decode` subcommand: offline NFS file handle decoder with field-by-field breakdown, OS/FS fingerprinting, and security assessment (no network access)
- Add NFSv4 export discovery via pseudo-FS fsid walking when MOUNT is unavailable
- Thread `nfs_port` through all analyzer v4 checks
- Fix retry on privileged port binding TIME_WAIT exhaustion
- Cap pseudo-FS walk to 10 children per directory
- Fix `is_root_dir` to parent-is-self only; add v4 probe to `escape --all`; prefer more handles over false negatives
- Extract shared test helpers, deduplicate server setup across integration tests
- Extract shared sideband helpers, move `Nfs3EscapeProbe` to engine
- Unify shell command lists, extract `require_write` guard (eliminates 160 duplicated lines)
- Extract NFSv4 connect helpers, use shared `export_components` / `build_export_lookup_ops` in analyzer
- Extract identity-change guard, merge `cmd_uid`/`cmd_gid` into shared helper
- `fuse.rs` `require_write!` and `get_fh!` macros eliminate 25 repeated guard blocks
- Add 32 unit tests for sanitization, HTML/markdown escape, `format_rwx`, `ShellHandle`, sideband helpers
- Add unit tests for NFS_ACL decode, RQUOTA decode, and escape engine mock probe
- 8 bug fixes across shell, analyzer, CLI, and nfs-v4 crate

## v1.1.0 (2026-08-16)

**Sideband RPC programs, NFSv4 analyzer fallback, and escape engine upgrade.**

- Add NFS_ACL client (program 100227) and F-5.14 POSIX ACL analyzer check
- Add RQUOTA client (program 100011) and F-5.15 UID enumeration analyzer check
- Analyzer NFSv4 fallback when MOUNT fails -- escape checks work on v4-only and image-backed exports
- Upgrade analyzer `check_escape` to use `find_escape_root()` (18 filesystem types instead of 3)
- Add F-2.11 (LOOKUPP export escape) and F-2.12 (cross-export lateral movement) analyzer checks
- Add `exports` shell command: discovers sibling exports via LOOKUPP traversal
- Add `escape --all` mode: gathers seeds from MOUNT v3, MOUNT v1, and NFSv4 LOOKUP
- Add NFSv4 escape path via LOOKUPP (`find_escape_v4`)
- Add `Nfs2EscapeProbe` for v2-only server escape
- Unified escape engine with `EscapeProbe` trait covering 18/19 Linux filesystem types
- Add AUTH_DH (AUTH_DES) cryptographic session implementation (RFC 2695, `auth-dh` feature)
- Add `--auth-dh-netname` / `--auth-dh-pubkey` CLI flags
- Add AUTH_SHORT credential replay with `--short-token` CLI flag
- FUSE mount over NFSv2, v3, and v4 with auto-detection via `NfsFuse<O: ShellOps>`
- Add `ShellOps` FUSE methods: `access`, `setattr`, `statfs`, `commit`, `with_credential`
- Fix unique NFSv4 client names per `V4Ops` instance (NFS4ERR_BAD_SEQID)
- Fix `ShellError` attachment to anyhow chains for correct FUSE errno mapping
- Auto-detect NFS version with TCP NULL verification and v2 direct port
- Deduplicate credential escalation and constants across shell backends
- Fix `escape-root` to use cwd as seed handle

## v1.0.0 (2026-08-08)

**Complete IANA registries, crates.io publication, and NFSv4 recon.**

- Publish all 8 protocol crates and the `nfswolf` binary on [crates.io](https://crates.io/crates/nfswolf)
- Complete IANA RPC program numbers registry (1251 entries)
- Complete IANA RPC auth flavor + status registries (19/19 each)
- Add RPCSEC_GSS v3 auth status codes 15-18 (RFC 7861)
- Add AUTH_TOOWEAK oracle probe (F-1.8)
- Scanner v4 SECINFO probing + auth flavor display
- Comprehensive auth flavor enumeration with SECINFO GSS mechanism decoding
- AUTH_SHORT session credential finding (F-3.9)
- NFSv4 escape via LOOKUPP, pNFS topology, SEC_LABEL, per-path SECINFO, xattrs
- OS fingerprinting via EXCHANGE_ID (op 42, v4.1)
- Handle acquisition matrix: MOUNT v1/v3 cross-version with pad/trim variants
- SECINFO_NO_NAME fallback + WRONGSEC oracle
- Golden vector tests for MOUNT and portmapper wire types
- Fix AUTH_TLS STARTTLS verifier encoding (RFC 9289 S4.1)
- NFSv4.1/v4.2 recon operations (EXCHANGE_ID, GETDEVICEINFO, GETDEVICELIST, SECINFO_NO_NAME, `sec_label`), always compiled in rather than feature-gated
- Wire all 37 NFSv4.0 operations with response decoders
- Rename crates from `nfswolf-*` to vendor-neutral names (`onc-xdr`, `onc-rpc-client`, etc.)
- Extract portmapper + rpcbind into `onc-rpcbind` crate
- Extract MOUNT into `nfs-mount` crate
- Add workspace metadata, semver prep, golden vector tests

## v0.8.0 (2026-07-28)

**Unified shell architecture and cross-version parity.**

- Unify `NfsShell` over `ShellOps` trait: v2, v3, and v4 share all 52 commands
- Enrich `ShellOps` types for full shell unification (Stage 1-4)
- Tab completion for all shell versions (v2, v3, v4)
- Add shell aliases: `ll`, `dir`, `type`, `del`, `rename`, `copy`, `id`, `su`, `download`, `upload`
- Remove 35 dead code items, enforce `#[expect]` over `#[allow]`
- Fix v2 shell `cd /` and absolute path resolution
- Cross-version shell consistency audit and fixes
- Fix blocking_lock with try_lock in pool checkin

## v0.7.0 (2026-07-27)

**In-tree protocol stack, domain API, credential ladder, NFSv2 shell.**

- Absorb the NFS protocol stack in-tree: split into 8 workspace crates (`onc-xdr-derive`, `onc-xdr`, `onc-rpc-client`, `onc-rpcbind`, `nfs-mount`, `nfs-v2`, `nfs-v3`, `nfs-v4`)
- Add `RpcTransport` seam and policy-free `DirectTransport` implementation
- Add `PooledTransport`: single `RpcTransport` carrying all connection policy
- NFSv3 domain API: `FileHandle`, `FileAttrs`, `FileType`, `DirEntryPlus`, `FsStat`, `FsInfo`
- `Nfs3Error` with `is_transient()`, `is_permission_denied()`, handle oracle predicates
- Evidence-driven credential ladder: `credential_ladder()` / `credential_ladder_with()` with mode-bit pruning and READDIRPLUS identity ranking
- Full NFSv2 shell via MOUNT v1 MNT with near-feature parity to v3
- Shell credential caching per file handle
- Add `escape` fallback to NFSv2 and BTRFS identity check fix
- `brute-handle` auto-fallback to NFSv2, reports all discovered handles
- F-1.7 mixed auth flavor downgrade detection
- Add MOUNT v1 and rpcbind modules
- 161 RFC-grounded tests across protocol crates
- Add proptest fuzz harness for XDR decoders (22 tests)
- Wire EXPORT enumeration after UDP portmapper discovery
- Probe WebNFS public file handle (F-2.9, MOUNT bypass)
- Patch three P0 correctness bugs found by RFC audit

## v0.6.0 (2026-07-02)

**CI/CD standardization and release tooling.**

- Standardize CI/CD workflows, scaffolding, and release tooling
- Set LICENSE copyright owner

## v0.5.0 (2026-06-29)

**Auto-escape and security hardening.**

- Add `scan --auto-escape` for automatic escape attempt during scanning
- Harden against full security review findings
- Make argument flags consistent across subcommands

## v0.4.0 (2026-06-28)

**Shell improvements and dependency updates.**

- Add `tree` command and escalation-aware `get` to shell
- Optional brute-handle seed from export handle
- Grouped CLI help sections
- Track stable Rust toolchain, set MSRV to 1.95

## v0.3.1 (2026-05-13)

Dependency update and vendor sync.

## v0.3.0 (2026-04-29)

**Shell log readers and scanner rewrite.**

- Add `last`, `lastb`, `lastlog` binary log reader commands to shell
- Rewrite scan module with PROG_MISMATCH probing, SIGINT handling, and UDP support

## v0.2.0 (2026-04-28)

**CLI restructure and performance.**

- Remove `attack` umbrella command; promote `escape`, `brute-handle`, `uid-spray` to top-level subcommands
- Remove `attack lock-dos` and, with it, the NLM (program 100021) and NSM (program 100024) clients and the F-6.1 analyzer check; F-6.x findings are documented as out of scope
- Parallelize port probes in scanner
- Handle multi-fragment RPC replies and isolate per-host scan panics
- Detach `mount` into a daemon so the FUSE handler outlives the launcher
- Fix five CLI bugs surfaced by live-server testing

## v0.1.0 (2026-04-17)

**Initial release.**

- Scanner with export enumeration and RPC service discovery
- Analyzer with security finding detection
- Export escape via file handle construction (ext4, XFS, BTRFS)
- Interactive NFSv3 shell with read/write operations
- FUSE mount with auto-UID escalation
- Handle brute-force with STALE/BADHANDLE oracle
- UID/GID spray with ACCESS oracle
- Six report formats: HTML, JSON, TXT, CSV, Markdown, console
- SOCKS proxy support
- Stealth mode with configurable delays
