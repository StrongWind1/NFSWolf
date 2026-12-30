<h1 align="center">nfs-v2</h1>

<p align="center">
  <strong>NFS version 2 (RFC 1094): all 18 procedures and the fixed-width wire format.</strong>
</p>

<p align="center">
  <a href="https://github.com/StrongWind1/NFSWolf/actions/workflows/ci.yml"><img src="https://github.com/StrongWind1/NFSWolf/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://crates.io/crates/nfs-v2"><img src="https://img.shields.io/crates/v/nfs-v2.svg" alt="crates.io"></a>
  <a href="../../rust-toolchain.toml"><img src="https://img.shields.io/badge/edition-2024-informational" alt="Edition 2024"></a>
  <a href="../../Cargo.toml"><img src="https://img.shields.io/badge/msrv-1.100-informational" alt="MSRV 1.100"></a>
  <a href="../../LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache 2.0"></a>
  <a href="https://docs.rs/nfs-v2"><img src="https://img.shields.io/docsrs/nfs-v2" alt="docs.rs"></a>
</p>

<p align="center">
  <a href="#usage">Usage</a> &bull;
  <a href="#api-reference">API reference</a> &bull;
  <a href="#protocol-coverage">Protocol coverage</a> &bull;
  <a href="#safety-and-hardening">Safety</a>
</p>

---

Part of the [NFSWolf](https://github.com/StrongWind1/NFSWolf) protocol stack.

NFSv2 is long obsolete and still enabled on plenty of servers, which is exactly why it matters. It is the weakest of the three versions by a wide margin: no way to negotiate a security flavor ([RFC 2623] sec. 2.7: MOUNT version 1 returns no list of them, so a client guesses or knows beforehand), no `ACCESS` procedure for advisory permission checks, and fixed 32-byte file handles with no length prefix. Generic over `onc_rpc_client::RpcTransport`, so it carries no connection policy of its own.

## Usage

```rust,no_run
use nfs_mount::MountClient;
use nfs_mount::wire::dirpath;
use nfs_v2::{Nfs2Client, Nfs2FileHandle};
use onc_rpc_client::rpc::opaque_auth;
use onc_rpc_client::transport::tokio::TokioIo;
use onc_rpc_client::{AuthSys, DirectTransport};
use onc_xdr::Opaque;
use tokio::net::TcpStream;

async fn example() -> Result<(), Box<dyn std::error::Error>> {
    let cred = AuthSys::root("client").to_opaque_auth(1);

    // MOUNT v1 hands out the fixed 32-byte handle NFSv2 uses.
    let stream = TcpStream::connect("192.0.2.10:20048").await?;
    let mount = MountClient::v1(DirectTransport::with_auth(TokioIo::new(stream), cred.clone(), opaque_auth::default()));
    let mounted = mount.mnt(dirpath(Opaque::borrowed(b"/export"))).await?;
    let root = Nfs2FileHandle::from_bytes(&mounted.bytes);

    let stream = TcpStream::connect("192.0.2.10:2049").await?;
    let nfs = Nfs2Client::new(DirectTransport::with_auth(TokioIo::new(stream), cred, opaque_auth::default()));
    let (fh, attrs) = nfs.lookup_path(&root, "etc/passwd").await?;
    let data = nfs.read_file(&fh).await?;
    println!("{} bytes, owner uid {}", data.len(), attrs.uid);
    Ok(())
}
```

## API reference

### Client types

| Type | Description |
|------|-------------|
| `Nfs2Client<T>` | Domain-level client: 18 procedures + `lookup_path()`, `read_file()`, `write_all()`, `list_dir()`, `readlink_raw()` |
| `DirPage` | One READDIR reply: its entries and the server's `eof` flag |
| `Listing` | What `list_dir()` returns: the entries, and `truncated` when the listing stopped before the server ended it |
| `Nfs2RawClient<T>` | Wire-level client: raw XDR types in and out, no status checking |
| `MountV1Client<T>` | Type alias for `nfs_mount::MountClient`, kept so old paths compile; construct it with `MountClient::v1(transport)`. New code should name `nfs_mount::MountClient` directly |

### Error and status types

| Type | Description |
|------|-------------|
| `Nfs2Error<E>` | Error type with `is_permission_denied()`, `is_stale()`, `is_not_found()` |
| `Nfs2Stat` | NFSv2 status codes (18 variants + `Unknown(u32)`) |

### Wire types

| Type | Description |
|------|-------------|
| `Nfs2FileHandle` | Fixed 32-byte file handle (`[u8; 32]`); `Nfs2FileHandle::from_bytes()` builds one from a MOUNT v1 reply |
| `Nfs2FileAttr` | File attributes (type, mode, size, uid, gid, timestamps); `is_fifo()` reads the character device numbered `wire::NFS2_FIFO_DEV` that servers send for a FIFO |
| `Nfs2SetAttr` | Attribute values for SETATTR; start from `Nfs2SetAttr::UNCHANGED` and set the fields to change |
| `wire::Timeval` | Seconds and microseconds; `Timeval::UNCHANGED` leaves a time alone and `Timeval::server_time()` asks for the server's clock |
| `wire::FType` | File type enum (9 variants + `Unknown(u32)`) |
| `PROGRAM` / `VERSION` | NFS program number (100003) and version (2) |
| `wire::FHSIZE` | File handle size constant (32) |

## Protocol coverage

All 18 NFSv2 procedures ([RFC 1094] sec. 2.2): `NULL`, `GETATTR`, `SETATTR`, `ROOT` (obsolete probe), `LOOKUP`, `READLINK`, `READ`, `WRITECACHE` (no-op), `WRITE`, `CREATE`, `REMOVE`, `RENAME`, `LINK`, `SYMLINK`, `MKDIR`, `RMDIR`, `READDIR`, `STATFS`. Both the domain client (`Nfs2Client`) and the raw client (`Nfs2RawClient`) expose all 18.

The domain client adds `lookup_path()` for multi-component path resolution, `read_file()` and `write_all()` for whole-file transfers in the protocol's 8192-byte pieces, and `list_dir()` for a whole directory.

### Names are bytes

A `filename` and a `path` are XDR strings with no character set (RFC 1094 sec. 2.3.7 and 2.3.8), and a server sends whatever bytes its file system holds. The wire types keep them as `Vec<u8>`, and every method that takes a name takes any byte string, `&str` included:

```rust,ignore
let (fh, _) = nfs.lookup(&dir, "passwd").await?;          // text
let (fh, _) = nfs.lookup(&dir, b"caf\xe9.txt").await?;    // Latin-1 bytes, sent as they are
for entry in nfs.list_dir(&dir, 10_000).await?.entries {
    let shown = String::from_utf8_lossy(&entry.name);     // for display only
    let (fh, _) = nfs.lookup(&dir, &entry.name).await?;   // look up by what the server sent
}
```

`readlink()` returns a link's target as text with invalid UTF-8 replaced, for display; `readlink_raw()` returns the bytes.

### What NFSv2 leaves to convention

Two things the RFC has no words for are handled the way the Linux client and server handle them:

- **"Set to the server's time."** `sattr` can leave a time alone or set it to a value, nothing else. A `useconds` of 1,000,000 asks for the server's clock: `Timeval::server_time(client_seconds)`.
- **A FIFO.** There is no `ftype` for one. A server sends a character device whose device number is all ones; `Nfs2FileAttr::is_fifo()` reads it.

## Verification

- **Against the RFC's XDR.** RFC 1094 predates the XDR language, so `tests/xdr/rfc1094-nfsv2.x` is a transcription of its definitions. Every argument and result of the 18 procedures, every `stat` and `ftype` value and the procedure table are checked against it, field by field.
- **Against an in-process server.** `tests/integration/server.rs` is an NFSv2 server behind `RpcTransport` that uses none of this crate's codecs: it reads each request through the XDR by the RFC's field names and requires the XDR to read each reply back unchanged. `tests/integration/client.rs` drives `Nfs2Client` and `Nfs2RawClient` against it, including a server that never ends a listing, repeats a cookie, or answers READ short.
- **Not against a real server.** No NFSv2 server was available when these were written. What a server *does* in the end-to-end tests is one reading of the RFC's prose, and the two conventions above are taken from the Linux client and server source.

## Safety and hardening

- `Nfs2Error::is_permission_denied()` identifies expected denials during identity probing, preventing false alarms.
- `Nfs2Error::is_stale()` detects stale handles that need re-lookup.
- `read_file()` refuses a file over `READ_FILE_MAX_BYTES` (256 MiB) on the first READ that reports its size, and caps what it assembles for a server that under-reports.
- `list_dir()` does not trust the server to end a listing: it stops at the caller's limit, at an empty page, and at a cookie that does not advance.
- `write()` sends one WRITE with the data as given, for a caller that wants to see what a server does with more than the protocol's 8192 bytes; `write_all()` never exceeds it.
- The `ROOT` procedure (proc 3) probes for non-compliant servers that leak handles without MOUNT -- a known bypass on certain embedded NFS implementations.

## Crate position

```text
onc-xdr-derive
  +-- onc-xdr
       +-- onc-rpc-client
            +-- onc-rpcbind
            +-- nfs-mount
            |    +-- nfs-v2  <-- this crate
            |    +-- nfs-v3
            +-- nfs-v4
```

## Provenance

Original NFSWolf work (Apache-2.0). Implements NFSv2 directly from the RFC with no upstream-derived code. Builds on `onc-xdr` and `onc-rpc-client`, which carry code from [Vaiz/nfs3](https://github.com/Vaiz/nfs3); see their NOTICE files.

## License

[Apache License 2.0](../../LICENSE)

[RFC 1094]: https://www.rfc-editor.org/rfc/rfc1094
[RFC 2623]: https://www.rfc-editor.org/rfc/rfc2623
