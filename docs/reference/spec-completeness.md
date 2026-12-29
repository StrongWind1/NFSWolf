# Spec completeness

Coverage of each in-tree protocol crate against its authoritative RFC. All crates are published on [crates.io](https://crates.io/crates/nfswolf).

## Coverage summary

| Crate | RFC | Spec Coverage | Procedures/Ops | Notes |
|-------|-----|--------------|----------------|-------|
| `onc-xdr` | RFC 4506 | **Complete** | All XDR types | `Pack`, `Unpack`, `Opaque`, `List`, `BoundedList`, `Void`, padding, length-hardened readers |
| `onc-xdr-derive` | RFC 4506 | **Complete** | `#[derive(XdrCodec)]` | Generates `Pack`/`Unpack` for structs and enums |
| `onc-rpc-client` | RFC 5531 | **Complete** | RPC v2 message types, AUTH_SYS, AUTH_DH | `RpcTransport` seam, `DirectTransport`, `AuthSys`, `AuthDhSession` (feature-gated), six named auth flavors plus `Unknown(u32)`, all 19 auth status codes |
| `onc-rpcbind` | RFC 1057 / RFC 1833 | **Complete** | Portmapper v2 (all 6: NULL, SET, UNSET, GETPORT, DUMP, CALLIT) + rpcbind v3 (all 8) and v4 (BCAST, GETVERSADDR, INDIRECT, GETADDRLIST, GETSTAT) | Full IANA RPC program numbers registry (1251 entries) |
| `nfs-mount` | RFC 1094 App A / RFC 1813 App I | **Complete** | v1 and v3: NULL, MNT, UMNT, UMNTALL, DUMP, EXPORT | Shared by `nfs-v2` and `nfs-v3` |
| `nfs-v2` | RFC 1094 | **Complete** | All 18 procedures | Fixed 32-byte handles, domain API |
| `nfs-v3` | RFC 1813 | **Complete** | All 22 procedures | Domain types (`FileHandle`, `FileAttrs`, `FileType`, `DirEntryPlus`), `Nfs3Error` with classification predicates |
| `nfs-v4` | RFC 7530 / RFC 8881 / RFC 7862 | **Complete** | Every operation of NFSv4.0, 4.1 and 4.2 (3 to 75 and 77) and every callback operation, typed in both directions | One `Nfs4Client` for all three minor versions; sessions, delegations, pNFS layouts of all five types, attributes 0 to 86, all 113 named `Nfs4Status` codes |

Every crate carries its own unit tests, and `make check-all` runs them with the rest of the workspace. Per-crate counts are not listed here because they change with nearly every release.

## Per-crate detail

### onc-xdr (RFC 4506)

All XDR data types from RFC 4506 are implemented:

- [x] Integer, Unsigned Integer, Hyper, Unsigned Hyper, Float, Double
- [x] Boolean, Enumeration
- [x] Fixed-length Opaque, Variable-length Opaque
- [x] String
- [x] Fixed-length Array, Variable-length Array
- [x] Structure, Discriminated Union
- [x] Void, Optional Data
- [x] Length-hardened readers (prevent over-allocation attacks)

### onc-rpc-client (RFC 5531)

- [x] RPC v2 message format (call + reply)
- [x] AUTH_NONE, AUTH_SYS (sec. 14), AUTH_SHORT
- [x] AUTH_DH / AUTH_DES (RFC 2695; the `auth-dh` feature of `onc-rpc-client`, always on in nfswolf)
- [x] `auth_flavor` wire enum: AUTH_NULL, AUTH_UNIX, AUTH_SHORT, AUTH_DES, RPCSEC_GSS (6), AUTH_TLS (7), plus `Unknown(u32)` so an unlisted flavor still decodes (the IANA flavor-name table used for display lives in the nfswolf binary, `flavor_name` in `src/proto/auth.rs`)
- [x] All 19 IANA-registered auth status codes
- [x] RPCSEC_GSS v3 status codes 15-18 (RFC 7861)
- [x] `RpcTransport` trait (the policy seam)
- [x] `DirectTransport` (zero-policy, one socket)
- [x] `Connector` for async TCP/IPv4/IPv6

### onc-rpcbind (RFC 1057 / RFC 1833)

- [x] Portmapper v2: NULL, SET, UNSET, GETPORT, DUMP, CALLIT
- [x] rpcbind v3: SET, UNSET, GETADDR, DUMP, CALLIT, GETTIME, UADDR2TADDR, TADDR2UADDR
- [x] rpcbind v4: BCAST, GETVERSADDR, INDIRECT, GETADDRLIST, GETSTAT
- [x] Full IANA RPC program number registry (1251 entries)

### nfs-mount (RFC 1094 Appendix A / RFC 1813 Appendix I)

- [x] MOUNT v1: NULL, MNT, UMNT, UMNTALL, DUMP, EXPORT
- [x] MOUNT v3: NULL, MNT, UMNT, UMNTALL, DUMP, EXPORT
- [x] Auth flavor extraction from MNT response
- [x] Export list with group parsing
- [x] Every encoding checked against the XDR of both RFCs (`tests/xdr/`), and the client run against a scripted mount daemon that checks each call against its version's procedure table

### nfs-v2 (RFC 1094)

All 18 NFSv2 procedures implemented:

- [x] NULL, GETATTR, SETATTR, ROOT, LOOKUP, READLINK
- [x] READ, WRITECACHE, WRITE, CREATE, REMOVE, RENAME
- [x] LINK, SYMLINK, MKDIR, RMDIR, READDIR, STATFS
- [x] Every argument and result checked field by field against RFC 1094's XDR (`tests/xdr/rfc1094-nfsv2.x`, a transcription: the RFC predates the XDR language of RFC 4506)

### nfs-v3 (RFC 1813)

All 22 NFSv3 procedures implemented:

- [x] NULL, GETATTR, SETATTR, LOOKUP, ACCESS, READLINK
- [x] READ, WRITE, CREATE, MKDIR, SYMLINK, MKNOD
- [x] REMOVE, RMDIR, RENAME, LINK, READDIR, READDIRPLUS
- [x] FSSTAT, FSINFO, PATHCONF, COMMIT
- [x] Every argument and result, on success and on failure, checked field by field against RFC 1813's XDR (`tests/xdr/rfc1813-nfsv3.x`, 142 definitions and the procedure table)
- [x] Client behaviour the RFC leaves to the client, run against an in-process server: cookie and verifier paging, READDIR when READDIRPLUS is `NFS3ERR_NOTSUPP`, a restart after `NFS3ERR_BAD_COOKIE`, short reads and writes, the write verifier, the three CREATE modes, the SETATTR guard
- [x] Live-tested against Linux knfsd (read and write) and Windows Server (read only)

- [x] Entries a listing returns without attributes or a handle (every READDIR entry; a mount point in a Linux server's READDIRPLUS) completed by LOOKUP
- [x] `NFS3ERR_JUKEBOX` resent by the pooled transport, for the requests that are safe to send twice

Not covered: the lock manager and status monitor protocols of RFC 1813 Appendix II (removed with the lock-DoS module), and NFSv3 over UDP beyond the single-call probes. WebNFS (RFC 2054) is probed, not implemented as a feature: `analyze` tries the public file handle over NFSv3 and NFSv2 and, when it answers, a multi-component LOOKUP in each form of RFC 2054 Section 6.1 (relative, absolute, and a native path behind `0x80`), and `escape` takes the public handle as a seed. The symbolic-link rules of Section 6.2 are not followed. No server with WebNFS was at hand: the probes are checked for what they send, not for what a server answers.

### nfs-v4 (RFC 7530, RFC 8881, RFC 7862)

All 37 NFSv4.0 operations (ops 3 to 39) implemented, plus the ILLEGAL sentinel (op 10044):

- [x] ACCESS, CLOSE, COMMIT, CREATE, DELEGPURGE, DELEGRETURN
- [x] GETATTR, GETFH, LINK, LOCK, LOCKT, LOCKU
- [x] LOOKUP, LOOKUPP, NVERIFY, OPEN, OPENATTR, OPEN_CONFIRM
- [x] OPEN_DOWNGRADE, PUTFH, PUTPUBFH, PUTROOTFH, READ, READDIR
- [x] READLINK, REMOVE, RENAME, RENEW, RESTOREFH, SAVEFH
- [x] SECINFO, SETATTR, SETCLIENTID, SETCLIENTID_CONFIRM, VERIFY, WRITE
- [x] RELEASE_LOCKOWNER, ILLEGAL

Stateful infrastructure:

- [x] SETCLIENTID lifecycle and lease renewal (`Nfs4Session`)
- [x] OPEN/CLOSE stateid tracking (`OpenState`)
- [x] LOCK/LOCKU/LOCKT state management (`LockState`)
- [x] Open-owner and lock-owner sequencing
- [x] Crash recovery primitives

All 19 NFSv4.1 operations (ops 40 to 58, RFC 8881 sec. 18):

- [x] BACKCHANNEL_CTL, BIND_CONN_TO_SESSION, EXCHANGE_ID, CREATE_SESSION, DESTROY_SESSION
- [x] FREE_STATEID, GET_DIR_DELEGATION, GETDEVICEINFO, GETDEVICELIST, LAYOUTCOMMIT
- [x] LAYOUTGET, LAYOUTRETURN, SECINFO_NO_NAME, SEQUENCE, SET_SSV
- [x] TEST_STATEID, WANT_DELEGATION, DESTROY_CLIENTID, RECLAIM_COMPLETE

All 13 NFSv4.2 operations (ops 59 to 71, RFC 7862 sec. 15), the extended-attribute operations (ops 72 to 75, RFC 8276) and LAYOUT_WCC (op 77, RFC 9766):

- [x] ALLOCATE, COPY, COPY_NOTIFY, DEALLOCATE, IO_ADVISE, LAYOUTERROR, LAYOUTSTATS
- [x] OFFLOAD_CANCEL, OFFLOAD_STATUS, READ_PLUS, SEEK, WRITE_SAME, CLONE
- [x] GETXATTR, SETXATTR, LISTXATTRS, REMOVEXATTR, LAYOUT_WCC

All 13 callback operations (CB ops 3 to 15), with the dispatcher that runs them:

- [x] CB_GETATTR, CB_RECALL (NFSv4.0)
- [x] CB_LAYOUTRECALL, CB_NOTIFY, CB_PUSH_DELEG, CB_RECALL_ANY, CB_RECALLABLE_OBJ_AVAIL
- [x] CB_RECALL_SLOT, CB_SEQUENCE, CB_WANTS_CANCELLED, CB_NOTIFY_LOCK, CB_NOTIFY_DEVICEID
- [x] CB_OFFLOAD (NFSv4.2)

Sessions and what runs on them:

- [x] EXCHANGE_ID with SP4_NONE, SP4_MACH_CRED and SP4_SSV; CREATE_SESSION; RECLAIM_COMPLETE (`SessionParams`, `Nfs4Client::open_session`)
- [x] Slot table with per-slot sequence IDs, resynchronisation after a lost request, `sa_cachethis` for operations that must not run twice (`Nfs41Session`)
- [x] Recovery from a lost session and from a server restart, with reclaim (`recover_session`, `reclaim_open`, `reclaim_lock`)
- [x] Backchannel on the client's own connection, with CB_SEQUENCE ordering and a reply cache (`CallbackDispatcher`, `onc_rpc_client::MuxTransport`)
- [x] Delegations: granted with OPEN, asked for with WANT_DELEGATION, directory delegations, recall and return
- [x] pNFS: LAYOUTGET, LAYOUTCOMMIT, LAYOUTRETURN, GETDEVICEINFO; layouts of all five types encoded and decoded (files, flexible files, block, SCSI, objects), with stripe/volume/RAID placement arithmetic for every layout type (including RFC 6688 block disk protection, RFC 9561 NVMe namespaces, and RFC 9766 `LAYOUT_WCC`)
- [x] Attributes 0 to 86 as typed values, including the umask attribute (RFC 8275) and delegated timestamps (RFC 9754)

Every encoding is checked in the test suite against the XDR published in the RFCs, and the client runs end to end against an in-process server that reads and writes through that same XDR.

- [x] SSV state protection: subkey derivation, the `SET_SSV` digests in both directions, and the SSV mechanism's integrity and sealed (AES-CBC) tokens (`ssv`)

!!! note "Library and tool"
    This is what the `nfs-v4` library does. Of the nfswolf commands, `shell` and `mount` speak NFSv4.0, 4.1 and 4.2 (`--nfs-version 4`, `4.1`, `4.2`); in a session they open files by handle when a server will not do I/O without an open. The NFSv4 probes of `scan`, `analyze` and version detection ask in NFSv4.0 and, when a server has none, carry on in an NFSv4.1 session, so the pseudo-filesystem listing and the NFSv4 findings also cover servers that speak nothing older; the NFSv4.1-only probes (GETDEVICELIST for pNFS data servers, SECINFO_NO_NAME for security flavors) run in a session too. `escape` gathers its NFSv4 seeds the same way but probes candidate handles over NFSv4.0, v3 and v2. No command does I/O through pNFS layouts or uses server-side copy.

## What is not covered

| Protocol | Status | Reason |
|----------|--------|--------|
| NLM (program 100021) | Removed in v0.2.0 | Lock-DoS attack module removed; F-6.x findings documented as out of scope |
| NSM (program 100024) | Removed in v0.2.0 | Paired with NLM removal |
| NFSv4.1 candidate probing in `escape` | Not wired in | `escape` forges handles for knfsd filesystems and probes them over NFSv4.0, v3 and v2; its seed gathering does fall back to NFSv4.1 |
| pNFS files and object layouts against a real server | Not live-tested | Flexible-files layouts are live-tested against Linux knfsd, down to input and output at the NFSv3 data server and layout recall, and block and SCSI layouts as far as their extents, device and LAYOUTCOMMIT; knfsd has no files layout and nothing serves object layouts any more, so those two are checked against the RFC XDR and the in-process server only |
| `WRITE_SAME` and `IO_ADVISE` against a real server | Not live-tested | The servers tried answer `NFS4ERR_NOTSUPP`; the encodings are checked against the RFC XDR and the in-process server |
| SSV and machine-credential state protection against a real server | Not live-tested | A client asks for either over RPCSEC_GSS (RFC 8881 sec. 18.35.3), so over AUTH_SYS servers refuse; the digests and tokens are checked against the RFC XDR, published AES-CBC and HMAC vectors, and the in-process server |
| RPCSEC_GSS wire format | Not implemented | Kerberos ticket encoding; nfswolf uses AUTH_SYS for offensive operations |
