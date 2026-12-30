<h1 align="center">nfs-v4</h1>

<p align="center">
  <strong>NFS version 4 (RFC 7530 / 8881 / 7862): a client for NFSv4.0, 4.1 and 4.2 with every operation typed, sessions, callbacks, delegations, pNFS layouts, server-side copy, sparse files and extended attributes.</strong>
</p>

<p align="center">
  <a href="https://github.com/StrongWind1/NFSWolf/actions/workflows/ci.yml"><img src="https://github.com/StrongWind1/NFSWolf/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://crates.io/crates/nfs-v4"><img src="https://img.shields.io/crates/v/nfs-v4.svg" alt="crates.io"></a>
  <a href="../../rust-toolchain.toml"><img src="https://img.shields.io/badge/edition-2024-informational" alt="Edition 2024"></a>
  <a href="../../Cargo.toml"><img src="https://img.shields.io/badge/msrv-1.100-informational" alt="MSRV 1.100"></a>
  <a href="../../LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache 2.0"></a>
  <a href="https://docs.rs/nfs-v4"><img src="https://img.shields.io/docsrs/nfs-v4" alt="docs.rs"></a>
</p>

<p align="center">
  <a href="#usage">Usage</a> &bull;
  <a href="#api-reference">API reference</a> &bull;
  <a href="#protocol-coverage">Protocol coverage</a> &bull;
  <a href="#verification">Verification</a> &bull;
  <a href="#safety-and-hardening">Safety</a>
</p>

---

Part of the [NFSWolf](https://github.com/StrongWind1/NFSWolf) protocol stack.

NFSv4 is a different shape from v2 and v3. Rather than one RPC per operation, the client batches operations into a single `COMPOUND` call that the server executes in order against a "current file handle" the operations mutate as they go, so `PUTROOTFH; LOOKUP "etc"; GETFH` is one round trip. MOUNT is gone: the server exports a single pseudo-filesystem tree reached from `PUTROOTFH`.

One `Nfs4Client` speaks all three minor versions. It starts in NFSv4.0; `open_session()` switches it to NFSv4.1 or 4.2, after which the same methods run inside the session and the operations those versions added become available. `with_transport()` gives the same client over another connection or credential, sharing the session and its slots. The client is generic over `onc_rpc_client::RpcTransport` and holds no policy: it does not retry, wait or reconnect.

## Usage

### NFSv4.0

```rust,no_run
use nfs_v4::{ArgOp, Nfs4Client};
use onc_rpc_client::DirectTransport;
use onc_rpc_client::transport::tokio::TokioIo;
use tokio::net::TcpStream;

async fn example() -> Result<(), Box<dyn std::error::Error>> {
    let stream = TcpStream::connect("192.0.2.10:2049").await?;
    let nfs = Nfs4Client::new(DirectTransport::new(TokioIo::new(stream)));

    // Walk to /etc and get its file handle in one round trip.
    let dir_fh = nfs.lookup_fh(&["etc"]).await?;

    // List directory entries with full attributes. Every attribute is optional:
    // a server returns only what it supports.
    for e in nfs.readdir_plus(&dir_fh).await? {
        let mode = e.info.as_ref().and_then(|i| i.mode).unwrap_or(0);
        let owner = e.info.as_ref().and_then(|i| i.owner.as_deref()).unwrap_or("?");
        println!("{} {mode:o} owner={owner}", e.name);
    }

    // Read a file chunk using the anonymous stateid.
    let file_fh = nfs.lookup_fh(&["etc", "hostname"]).await?;
    let (data, eof) = nfs.read_chunk(&file_fh, 0, 65536).await?;
    println!("{} bytes, eof={eof}", data.len());

    // Stateful workflow: establish a client ID, then open/read/close. The
    // owner carries the sequence NFSv4.0 keeps for opens and locks.
    let owner = nfs.establish("my-client", "0.0.0.0.0.0").await?;
    let (open, _info) = nfs.open_read(&owner, &dir_fh, "passwd").await?;
    let (data, _eof) = nfs.read_via_open(&open, 0, 65536).await?;
    println!("{} bytes", data.len());
    nfs.close_file(&owner, &open).await?;

    // Or send a raw COMPOUND.
    let res = nfs.compound(vec![ArgOp::Putrootfh, ArgOp::Lookup("etc".into()), ArgOp::Getfh]).await?;
    println!("COMPOUND status {}, {} results", res.status, res.results.len());
    Ok(())
}
```

### NFSv4.1 and 4.2: sessions

```rust,no_run
use nfs_v4::{Fattr4, MinorVersion, Nfs4Client, OpenRequest, SessionParams, SetxattrOption4};
use onc_rpc_client::DirectTransport;
use onc_rpc_client::transport::tokio::TokioIo;
use tokio::net::TcpStream;

async fn example() -> Result<(), Box<dyn std::error::Error>> {
    let stream = TcpStream::connect("192.0.2.10:2049").await?;
    let nfs = Nfs4Client::new(DirectTransport::new(TokioIo::new(stream)));

    // EXCHANGE_ID, CREATE_SESSION, RECLAIM_COMPLETE. From here every call runs
    // in the session, behind a SEQUENCE operation on a slot of its own.
    let session = nfs.open_session(&SessionParams::new("my-client", MinorVersion::V42)).await?;
    println!("{} slots", session.slot_count());

    // In a session the owner needs no round trip and keeps no sequence.
    let owner = nfs.state_owner("my-client").await?;
    let dir = nfs.lookup_fh(&["srv"]).await?;
    let (open, _info) = nfs.open(&owner, &dir, OpenRequest::create("report.bin", Fattr4::default())).await?;

    // NFSv4.2: extended attributes, sparse reads, and a map of data and holes.
    let _cinfo = nfs.setxattr(&open.fh, "origin", b"nightly", SetxattrOption4::Either).await?;
    let (bytes, eof) = nfs.read_sparse(&open.fh, open.stateid, 0, 1 << 20).await?;
    println!("{} bytes, eof={eof}", bytes.len());
    for extent in nfs.data_extents(&open.fh, open.stateid).await? {
        println!("{:>12} +{:<12} {}", extent.offset, extent.length, if extent.is_data { "data" } else { "hole" });
    }

    nfs.close_file(&owner, &open).await?;
    nfs.close_session().await?;
    Ok(())
}
```

### Callbacks

From NFSv4.1 the server calls the client back on the client's own connection. `MuxTransport` carries calls in both directions; `CallbackDispatcher` runs the callbacks and enforces the backchannel's sequencing; `CbState` records what the server asked for. Without a backchannel a server grants no delegations and no layouts, since it could not recall them.

```rust,no_run
use std::sync::Arc;

use nfs_v4::cb::{CallbackDispatcher, CbState};
use nfs_v4::{MinorVersion, Nfs4Client, SessionParams};
use onc_rpc_client::MuxTransport;
use onc_rpc_client::transport::tokio::TokioIo;
use tokio::net::TcpStream;

/// The RPC program number the client answers callbacks on.
const CB_PROGRAM: u32 = 0x4000_0000;

async fn example() -> Result<(), Box<dyn std::error::Error>> {
    let (reader, writer) = TcpStream::connect("192.0.2.10:2049").await?.into_split();
    let events = Arc::new(CbState::new());
    let dispatcher = Arc::new(CallbackDispatcher::new(CB_PROGRAM, Arc::clone(&events)));
    let (transport, driver) = MuxTransport::with_callbacks(TokioIo::new(reader), TokioIo::new(writer), dispatcher.clone());
    tokio::spawn(driver.run());

    let nfs = Nfs4Client::new(transport);
    let session = nfs.open_session(&SessionParams::new("my-client", MinorVersion::V41).with_backchannel(CB_PROGRAM)).await?;
    // The dispatcher answers only the sessions it has been told of.
    dispatcher.add_session(*session.session_id(), session.back_chan().maxrequests);
    // With several calls in flight, a callback can overtake the reply it is
    // about; given the session, such a callback is made to wait.
    events.watch_session(session.clone());

    // ... open files; tell `events` which delegations and layouts are held ...

    // A recall is answered by giving back what was recalled.
    while let Some(event) = events.next_event() {
        let _answered = nfs.answer_callback(&event).await?;
    }
    Ok(())
}
```

## API reference

### Client, sessions and state

| Type | Description |
|------|-------------|
| `Nfs4Client<T>` | The client, for all three minor versions: namespace and attribute operations, opens and locks, delegations, sessions and their recovery, pNFS layouts and devices, and the NFSv4.2 additions |
| `Nfs4Error<E>` | Error type with `is_transient()`, `is_permission_denied()`, `is_not_found()`, `is_stale()`, `is_grace()`, `is_stale_clientid()`, `is_expired()` and `is_session_lost()` classification predicates; carries typed payloads (`Denied`, `SetattrPartial`, `ClientIdInUse`, `LayoutTryLater`), and `WrongMinorVersion` is raised before anything is sent |
| `MinorVersion` | `V40`, `V41`, `V42` |
| `SessionParams` | What `open_session()` asks for: owner, verifier, state protection, channel limits, backchannel, whether to send `RECLAIM_COMPLETE` |
| `Nfs41Session` | A session's slot table: which slots are free, each slot's sequence ID, and bringing a slot back in step with the server after a lost request |
| `SessionRecovery` | How `recover_session()` got the client going again: a new session, or a new client ID whose state must be reclaimed |
| `ssv::Ssv` | A client's copy of the secret state verifier of `SP4_SSV` protection: subkeys, the `SET_SSV` digests (`Nfs4Client::update_ssv` computes and checks them), and both tokens of the SSV mechanism, the integrity token and the sealed (AES-CBC encrypted) one |
| `Nfs4Session` | The client ID and open-owner that opens and locks are made under; in NFSv4.0 also the owner's sequence |
| `OpenRequest` | What to open and how: access and deny modes, create mode, claim, delegation wants |
| `OpenState` | An open: stateid, file handle, modes, and the delegation that came with it |
| `LockState` | A lock-owner's locks: stateid, owner, sequence, ranges |
| `LayoutGetRequest` / `LayoutGetReply` / `LayoutCommitRequest` | pNFS layout requests and replies |
| `CopyRequest` / `CopyOutcome` | Server-side copy: done, started in the background, or refused with the requirements the server could meet |
| `Extent` | A run of a file that is all data or all hole |

### Callbacks (`nfs_v4::cb`)

| Type | Description |
|------|-------------|
| `CallbackDispatcher<H>` | Runs `CB_COMPOUND`s against a handler: checks the callback program and version, enforces `CB_SEQUENCE` rules and the backchannel reply cache, and implements `onc_rpc_client::CallbackService` |
| `CbHandler` | The trait a handler implements, one method per callback operation |
| `CbState` | A ready-made handler that validates recalls against what the client holds and queues `CbEvent`s |
| `CbEvent` | What the server asked for: a delegation or layout recall, a directory or device notification, an offload result, a slot recall, and the rest |
| `CbArgOp` / `CbResOp` | Every callback operation's arguments and results |

### COMPOUND builder and wire types

| Type | Description |
|------|-------------|
| `CompoundBuilder` | Chainable builder for hand-made COMPOUNDs |
| `CompoundArgs` / `CompoundRes` | Wire-level COMPOUND request and response |
| `ArgOp` | Every NFSv4 operation with typed arguments: 74 operations plus ILLEGAL |
| `ResOp` / `ResOpData` | Result operation with typed payloads, including the bodies some statuses carry (a denied lock's holder, the size a device address needs) |
| `Nfs4Status` | 113 named status codes (every `nfsstat4` across RFC 7530, 8881, 7862 and 8276) with `Display`, `Pack`/`Unpack`, and classification predicates |
| `Attr4` / `Fattr4` / `Fattr4Decoded` | Attributes 0 through 86 as typed values; the wire container; and a decoded view |
| `AttrRequest` | A bitmap of attributes to ask for |
| `Stateid4` | State ID, with the special stateids as constants |

### pNFS (`nfs_v4::pnfs`)

| Type | Description |
|------|-------------|
| `LayoutBody` / `DeviceAddrBody` / `LayoutCommitUpdateBody` / `LayoutReturnBody` / `LayoutHintBody` / `LayoutWccBody` | Layout segments, device addresses, commit/stats updates, layout returns, creation hints and `LAYOUT_WCC` bodies, encoded and decoded by layout type |
| `files::FileLayout4` | NFSv4.1 file layout, with `validate()` and `locate()` mapping a file offset to a data server, a file handle and an offset there, for sparse and dense layouts |
| `flexfiles::FfLayout4` | Flexible-files layout: mirrors, data servers, the stateid and credentials to use at each; plus its error, statistics and RFC 9766 WCC reports |
| `block::BlockLayout4` / `scsi::ScsiLayout4` / `objects::OsdLayout4` | Block (including RFC 6688 GPT GUID, CoW extents and volume topology resolution), SCSI (including RFC 9561 NVMe namespaces, CoW extents and topology resolution) and object layouts (with RFC 5664 striping/mirroring/RAID 0/4/5/PQ placement) |

### Domain types

| Type | Description |
|------|-------------|
| `Nfs4FileInfo` | Domain-level file attributes, each an `Option` (type, size, mode, `owner` / `owner_group` strings, link count, fileid, fsid, change, times) |
| `Nfs4DirEntry` | Directory entry: `name` (text for display) and `raw_name` (the bytes as sent), cookie, optional file handle, optional `Nfs4FileInfo` |
| `DirListing` | A directory with what a listing shows around it, from `Nfs4Client::list_dir_around`: the entries, the directory's own attributes and its parent's handle and attributes, in one COMPOUND when the directory fits in a page. The caller chooses the `READDIR` page size; in a session it is kept under the session's reply limit |
| `Nfs4FileType` | File type enum (Regular, Directory, Symlink, BlockDev, CharDev, Socket, Fifo, NamedAttr, AttrDir) |
| `ChangeInfo4` | Change info (before/after change IDs, atomicity flag) |

### Names are bytes

A `component4` is an `opaque<>` under its typedefs and a `linktext4` is one outright (RFC 7530 sec. 2.1). Servers that do not limit names to UTF-8 are "very common" and treat them as uninterpreted bytes (sec. 12.3); they are told to leave a name as received and to compare names octet by octet (sec. 12.8). A server that does limit names to UTF-8 may answer `NFS4ERR_INVAL` to one that is not (sec. 12.7). So every name and link target in `ArgOp`, `ResOpData` and the callback types is a `Vec<u8>`, and every client and `CompoundBuilder` method that takes a name takes any byte string, `&str` included.

The methods that return names for display (`readlink`, `list_dir`, `listxattrs`, and `Nfs4DirEntry::name`) replace invalid UTF-8 with U+FFFD. To act on a listed entry, use the bytes: `Nfs4DirEntry::raw_name`, `readlink_raw`, `list_dir_raw`, `listxattrs_raw`. Owner and group strings, tags, network addresses and server names stay text.

### Constants

| Constant | Description |
|------|-------------|
| `PROGRAM` | NFS program number (100003) |
| `VERSION` | NFSv4 version (4) |
| `NFS4_PROC_COMPOUND` | COMPOUND procedure number (1) |

## Protocol coverage

| | Operations | Client support |
|---|---|---|
| **NFSv4.0** ([RFC 7530]) | 3-39 | Namespace, attributes, `OPEN`/`CLOSE`/`OPEN_DOWNGRADE` with every create mode and claim, byte-range locks, delegations, the SETCLIENTID lifecycle, reclaim after a server restart |
| **NFSv4.1** ([RFC 8881]) | 40-58 | `EXCHANGE_ID` with every state-protection mode, `SET_SSV` with its digests, sessions with slot tables and recovery, one session over several connections and credentials, `RECLAIM_COMPLETE`, stateid testing and freeing, `SECINFO_NO_NAME`, delegations without an open, directory delegations, layouts and devices, backchannel control, connection binding |
| **NFSv4.2** ([RFC 7862]) | 59-71 | `READ_PLUS`, `SEEK`, `ALLOCATE`/`DEALLOCATE`, `WRITE_SAME`, `COPY` (synchronous, background, and between servers with `COPY_NOTIFY`), `CLONE`, `IO_ADVISE`, `LAYOUTERROR`, `LAYOUTSTATS` |
| **Extended attributes** ([RFC 8276]) | 72-75 | `GETXATTR`, `SETXATTR`, `LISTXATTRS`, `REMOVEXATTR` |
| **Layout WCC** ([RFC 9766]) | 77 | `LAYOUT_WCC` |
| **Callbacks** | 3-15 | Every `CB_COMPOUND` operation of all three minor versions |

Also covered: attributes 0-86, including the umask attribute ([RFC 8275]) and delegated timestamps and open-XOR-delegation ([RFC 9754]); all five layout types (files, flexible files [RFC 8435], block [RFC 5663], SCSI [RFC 8154] with NVMe namespaces [RFC 9561], objects [RFC 5664]); and reporting layout errors under the anonymous stateid ([RFC 9737]).

Not in this crate: RPCSEC_GSS ([RFC 7861], [RFC 5403]) belongs to the RPC layer, and `onc-rpc-client` does not have it. One consequence reaches into NFSv4.1: a client asks for `SP4_SSV` or `SP4_MACH_CRED` state protection over RPCSEC_GSS (RFC 8881 sec. 18.35.3), so over AUTH_SYS a server that follows the RFC grants neither, and the SSV support here -- digests, integrity tokens, sealed tokens -- is of use only over a transport that adds it. Connecting to pNFS data servers is the caller's business, as connections always are: the crate decodes the layout, does the stripe arithmetic, and reads and writes at a data server through any `Nfs4Client` the caller opens there.

## Verification

- **Against the RFCs.** The test suite carries the machine-readable XDR from the RFCs and an interpreter for it. Every operation's arguments and results, in every union arm, every attribute, every layout type and every callback is encoded or decoded by this crate and checked against what the RFC's own definition produces, field by field.
- **End to end.** The client runs against an in-process NFSv4 server over real RPC framing: sessions with a reply cache, state-owner sequences, share reservations, byte-range locks, delegations and recalls, layouts with data servers, background copies and callbacks on the client's connection. The server reads every request through the RFC XDR and checks its own replies against it, so a malformed message in either direction fails the test.
- **Faults.** Lost requests, lost replies, retransmissions, a server that forgets its sessions, and a server restart with reclaim are all exercised.
- **Against a real server.** `tests/integration/live.rs` runs the client against a server named by `NFS_TEST_HOST`, in each minor version it speaks: the namespace, the session handshake and concurrent calls over the slot table, opens with every sequence NFSv4.0 keeps, writes, byte-range locks, `OPEN_DOWNGRADE`, delegations granted and recalled (on the backchannel, and on the connection an NFSv4.0 server opens to the client), a directory delegation granted and recalled, a background copy reported by `CB_OFFLOAD`, holes, `READ_PLUS`, extended attributes, server-side copy and clone, and pNFS: flexible-files layouts fetched, decoded and returned, their device looked up, file data written and read at the NFSv3 data server they name, a layout recalled with `CB_LAYOUTRECALL`, and block and SCSI layouts with their extents, their volume or logical unit and a `LAYOUTCOMMIT` (the blocks themselves are not touched: that takes the shared storage device). They have passed against Linux knfsd (kernels 6.8, 6.12 and 7.3) in NFSv4.0, 4.1 and 4.2 and against Windows Server in NFSv4.1; directory delegations need Linux 6.19 or later. Not yet run against a real server: files and object layouts; `WRITE_SAME` and `IO_ADVISE`, which the servers tried decline; and SSV state protection, which knfsd does not implement and which is asked for over RPCSEC_GSS. The tests are ignored unless asked for, and write nothing unless `NFS_TEST_WRITE_DIR` names a directory they may use.

## Safety and hardening

- The server is untrusted. Directory listings, device lists and extended-attribute listings stop on an empty page, on a cookie that does not advance, and at a fixed cap, as well as at end-of-list. `read_file()` refuses to assemble more than 256 MiB. A `READ_PLUS` hole cannot make the client allocate more than it asked to read. `data_extents()` stops when the server's answers stop making progress.
- An operation the minor version does not have is refused locally with `WrongMinorVersion`, before anything is sent. `compound()` and `compound_raw()` send exactly what they are given, for callers that probe.
- A request that got no reply is assumed to have run. If it had not, the session slot is brought back in step with a `SEQUENCE` sent alone, so that the waiting request can never be answered with another request's cached reply.
- Operations that must not run twice ask the server to keep their reply (`sa_cachethis`); a transport that retransmits gets that reply and the operation runs once.
- `Nfs4Error` provides classification predicates for automated decision-making: `is_transient()` for circuit breaker integration, `is_permission_denied()` for expected denials during credential probing, `is_stale()`, `is_stale_clientid()` and `is_session_lost()` for recovery.
- Every `establish()` and every `SessionParams::new()` uses a new verifier, so the server treats the result as a new incarnation of the client and discards what an earlier one left behind. A client talking to a pNFS data server starts from the metadata server's parameters (`session_params()`), so that it remains one client to both.

## Crate position

```text
onc-xdr-derive
  +-- onc-xdr
       +-- onc-rpc-client
            +-- onc-rpcbind
            +-- nfs-mount
            |    +-- nfs-v2
            |    +-- nfs-v3
            +-- nfs-v4       <-- this crate
```

## Provenance

Original NFSWolf work (Apache-2.0), implemented directly from the RFCs with no upstream-derived code. Builds on `onc-xdr` and `onc-rpc-client`, which carry code from [Vaiz/nfs3](https://github.com/Vaiz/nfs3); see their NOTICE files. The test suite includes the XDR definitions published in the RFCs, which are IETF code components under the Simplified BSD License; see [NOTICE](NOTICE).

## License

[Apache License 2.0](../../LICENSE)

[RFC 7530]: https://www.rfc-editor.org/rfc/rfc7530
[RFC 8881]: https://www.rfc-editor.org/rfc/rfc8881
[RFC 7862]: https://www.rfc-editor.org/rfc/rfc7862
[RFC 8276]: https://www.rfc-editor.org/rfc/rfc8276
[RFC 8275]: https://www.rfc-editor.org/rfc/rfc8275
[RFC 9754]: https://www.rfc-editor.org/rfc/rfc9754
[RFC 9766]: https://www.rfc-editor.org/rfc/rfc9766
[RFC 9737]: https://www.rfc-editor.org/rfc/rfc9737
[RFC 9561]: https://www.rfc-editor.org/rfc/rfc9561
[RFC 8435]: https://www.rfc-editor.org/rfc/rfc8435
[RFC 8154]: https://www.rfc-editor.org/rfc/rfc8154
[RFC 5663]: https://www.rfc-editor.org/rfc/rfc5663
[RFC 5664]: https://www.rfc-editor.org/rfc/rfc5664
[RFC 7861]: https://www.rfc-editor.org/rfc/rfc7861
[RFC 5403]: https://www.rfc-editor.org/rfc/rfc5403
