<h1 align="center">nfs-v3</h1>

<p align="center">
  <strong>NFS version 3 (RFC 1813): all 22 procedures, the MOUNT v3 protocol, and domain types over the raw wire format.</strong>
</p>

<p align="center">
  <a href="https://github.com/StrongWind1/NFSWolf/actions/workflows/ci.yml"><img src="https://github.com/StrongWind1/NFSWolf/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://crates.io/crates/nfs-v3"><img src="https://img.shields.io/crates/v/nfs-v3.svg" alt="crates.io"></a>
  <a href="../../rust-toolchain.toml"><img src="https://img.shields.io/badge/edition-2024-informational" alt="Edition 2024"></a>
  <a href="../../Cargo.toml"><img src="https://img.shields.io/badge/msrv-1.100-informational" alt="MSRV 1.100"></a>
  <a href="../../LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache 2.0"></a>
  <a href="https://docs.rs/nfs-v3"><img src="https://img.shields.io/docsrs/nfs-v3" alt="docs.rs"></a>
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

A complete NFSv3 client split into two layers. The `wire` module provides the raw XDR types transcribed verbatim from the RFC. The `api` module provides ergonomic domain types -- file handles with hex encoding, structured attributes, access-bit constants, and directory-listing pages. `Nfs3Client` sits between them: one method per procedure, wire types in and out, no policy. Generic over `onc_rpc_client::RpcTransport`, so it carries no connection policy of its own.

## Usage

```rust,no_run
use nfs_mount::MountClient;
use nfs_mount::wire::dirpath;
use nfs_v3::wire::{GETATTR3args, Nfs3Result};
use nfs_v3::{FileAttrs, FileHandle, Nfs3Client, Nfs3Error};
use onc_rpc_client::rpc::opaque_auth;
use onc_rpc_client::transport::net::Connector;
use onc_rpc_client::transport::tokio::TokioConnector;
use onc_rpc_client::{AuthSys, DirectTransport};
use onc_xdr::Opaque;

async fn example() -> Result<(), Box<dyn std::error::Error>> {
    let cred = AuthSys::root("client").to_opaque_auth(1);

    // TokioConnector returns a TokioIo<TcpStream>, the I/O type DirectTransport expects.
    let io = TokioConnector.connect("192.0.2.10:20048".parse()?).await?;
    let mount = MountClient::v3(DirectTransport::with_auth(io, cred.clone(), opaque_auth::default()));
    let mounted = mount.mnt(dirpath(Opaque::borrowed(b"/export"))).await?;

    let io = TokioConnector.connect("192.0.2.10:2049".parse()?).await?;
    let nfs = Nfs3Client::new(DirectTransport::with_auth(io, cred, opaque_auth::default()));
    let root = FileHandle::from_bytes(&mounted.bytes).to_nfs_fh3();
    match nfs.getattr(&GETATTR3args { object: root }).await? {
        Nfs3Result::Ok(ok) => println!("mode {:o}", FileAttrs::from_fattr3(&ok.obj_attributes).mode),
        Nfs3Result::Err((status, _)) => println!("refused: {:?}", Nfs3Error::from_nfsstat3(status)),
        _ => {}, // Nfs3Result is #[non_exhaustive]
    }
    Ok(())
}
```

The MOUNT client lives in [`nfs-mount`](../nfs-mount). `nfs_v3::MountClient` is a type alias for `nfs_mount::MountClient`, kept so old paths compile.

## API reference

### Client and error types

| Type | Description |
| ------ | ------------- |
| `Nfs3Client<T>` | Client with one method per NFSv3 procedure (22 total) |
| `MountClient<T>` | Type alias for `nfs_mount::MountClient`, kept so old paths compile; new code should name `nfs_mount::MountClient` |
| `Nfs3Error` | Classified status codes with oracle and permission predicates |
| `Nfs3Fault<E>` | Structured fault type for domain-level operations |
| `MountError` | Re-export of `nfs_mount::MountError` |

### Domain types (`api` module)

| Type | Description |
| ------ | ------------- |
| `FileHandle` | Opaque file handle with hex encode/decode and equality |
| `FileAttrs` | Domain-level file attributes (type, mode, size, uid, gid, times) |
| `FileType` | File type enum (regular, directory, symlink, block/char, fifo, socket) |
| `DirEntryPlus` | Directory listing entry: fileid, name (for display, and as the bytes sent), cookie, and optional attributes and handle |
| `DirEntry` | READDIR entry: fileid, name and cookie |
| `DirPage` / `NamePage` | A page of directory entries from READDIRPLUS / READDIR |
| `FsInfo` / `FsStat` | Filesystem info and space statistics |
| `PathConf` | The six PATHCONF values: link and name limits, truncation, chown restriction, case handling |
| `SpecialFile` | What `make_node` creates: character or block device, socket, FIFO |
| `NfsTime` | Seconds + nanoseconds |
| `ReadChunk` | Result from a READ operation |
| `WriteAck` | Result from a WRITE operation |
| `WriteStable` | Write stability level (Unstable, DataSync, FileSync) |
| `CreateMode` | Deprecated: no method accepts it; use `create_file`, `create_file_guarded` or `create_file_exclusive` |
| `HexError` | Invalid hex string error |
| `access` module | Access-bit constants: `READ`, `LOOKUP`, `MODIFY`, `EXTEND`, `DELETE`, `EXECUTE` |

### Wire types (`wire` module)

| Type | Description |
| ------ | ------------- |
| `nfs_fh3` | Raw file handle |
| `fattr3` / `nfsstat3` / `ftype3` | Core wire types |
| `Nfs3Result<T, E>` / `Nfs3Option<T>` | Generic result and optional types |
| `PROGRAM` / `VERSION` | NFS program number (100003) and version (3) |
| 21 pairs of `*3args` / `*3res` | Wire-level procedure arguments and results (`NULL` takes and returns void) |

## Protocol coverage

All 22 NFSv3 procedures ([RFC 1813] sec. 3.3): `NULL`, `GETATTR`, `SETATTR`, `LOOKUP`, `ACCESS`, `READLINK`, `READ`, `WRITE`, `CREATE`, `MKDIR`, `SYMLINK`, `MKNOD`, `REMOVE`, `RMDIR`, `RENAME`, `LINK`, `READDIR`, `READDIRPLUS`, `FSSTAT`, `FSINFO`, `PATHCONF`, `COMMIT`.

MOUNT v3 ([RFC 1813] appendix I), which supplies the root file handle before NFS operations begin, is implemented in `nfs-mount`; the `MountClient` alias and the `wire::mount` module re-export it here.

The domain API covers every procedure too, and what the RFC leaves to the client:

| Procedure | Domain method | Client behaviour |
| --- | --- | --- |
| `LOOKUP` | `resolve`, `walk` | Names are bytes: every method takes `&str` or `&[u8]` |
| `READDIRPLUS`, `READDIR` | `list_dir`, `list_dir_capped`, `list_dir_filled`, `fill_entries`, `list_dir_page`, `list_names_page` | Pages with the cookie and its verifier; lists with `READDIR` when the server answers `READDIRPLUS` with `NFS3ERR_NOTSUPP`; starts over once after `NFS3ERR_BAD_COOKIE`; bounded by the caller's cap. `list_dir_filled` completes the entries that came without attributes or a handle with a `LOOKUP` each, which is also how a mount point on a Linux server is seen. `Nfs3Client::with_dir_page_size` sets the reply size asked for per page (64 KiB unless set); FSINFO's `dtpref` is what the server prefers |
| `READ` | `read_at`, `read_all`, `read_all_capped` | A short read is not end-of-file; bounded by the caller's cap |
| `WRITE`, `COMMIT` | `write_at`, `commit_range`, `commit_verifier` | The count written and the write verifier are returned for the caller to act on |
| `CREATE` | `create_file`, `create_file_guarded`, `create_file_exclusive` | One method per mode; the exclusive one takes the verifier |
| `SETATTR` | `set_attrs`, `set_attrs_guarded` | The ctime guard; the attributes after the change |
| `MKNOD` | `make_node` | Devices, sockets and FIFOs by `SpecialFile` |
| the rest | `attrs`, `check_access`, `read_link`, `read_link_raw`, `create_dir`, `create_symlink`, `unlink`, `remove_dir`, `rename_entry`, `hard_link`, `stat_fs`, `info_fs`, `path_conf`, `ping` | |

`NFS3ERR_JUKEBOX` asks for a request to be sent again ([RFC 1813] sec. 2.6). The client retries nothing itself, but it tells the transport, through `RpcTransport::call_checked`, which replies ask for that and only for requests that are safe to send twice; a transport with a retry policy acts on it, and `DirectTransport` sends every call once.

Not covered: the lock manager of [RFC 1813] appendix II. WebNFS ([RFC 2054]) needs nothing of its own here: the public file handle is an empty `FileHandle`, and a multi-component `LOOKUP` is a `resolve` whose name is the path; the canonical and native path escapes of sec. 6.1 are the caller's to write.

## Verification

- **Against the RFC.** The test suite carries the XDR definitions of [RFC 1813] (`tests/xdr/rfc1813-nfsv3.x`: 142 definitions and the procedure table) and uses the workspace's XDR interpreter. Every argument structure this crate encodes and every result it decodes, on success and on failure and in every union arm, is checked against what the RFC's own definition produces, field by field.
- **End to end.** The client runs against an in-process NFSv3 server behind the transport seam. The server reads every request through the RFC's XDR and checks its own replies against it, so a malformed message in either direction fails the test. It pages directories, can lack `READDIRPLUS`, lets cookies go stale, and reads and writes short.
- **Against a real server.** `tests/integration/live.rs` runs against the export named by `NFS_TEST_HOST` and `NFS_TEST_EXPORT`: MOUNT, everything that can be read without changing anything (including both ways of listing in small pages, which must agree), and, in a directory named by `NFS_TEST_WRITE_DIR`, the three create modes, unstable writes and `COMMIT`, the `SETATTR` guard, links, `MKNOD`, a name that is not UTF-8 and a listing of several pages. The read-only tests have passed against Linux knfsd (kernels 6.8 and 6.12) and Windows Server, the write cycle against knfsd 6.8. The tests are ignored unless asked for.

## Safety and hardening

Two protocol properties are load-bearing for security work:

**File handles are bearer tokens.** A handle obtained under one credential keeps working under any other. A server that checks its export list only at mount time does not re-check how you got it, so a stolen or guessed handle gets past that check ([RFC 2623] sec. 2.6). Handles can be reused across identity switches, and a handle constructed rather than looked up is just as valid.

**`ACCESS` is advisory.** The server answers what it believes the caller may do and is not required to be right ([RFC 1813] sec. 3.3.4). Confirm by attempting the actual operation.

`Nfs3Error` classifies every status code for automated decision-making:

| Predicate | Purpose |
| --- | --- |
| `is_transient()` | I/O, JUKEBOX, SERVERFAULT -- trouble on the server, not a decision about the request; only JUKEBOX asks for a retry |
| `is_permission_denied()` | PERM, ACCES -- expected during identity probing |
| `is_handle_oracle_hit()` | STALE (70) -- right format, wrong inode/generation |
| `is_handle_oracle_miss()` | BADHANDLE (10001) -- wrong format entirely |

The STALE/BADHANDLE distinction ([RFC 1813] sec. 2.6) enables targeted handle brute-force: STALE means the format is correct and only the inode or generation needs varying; BADHANDLE means the entire structure is wrong.

## Crate position

```text
onc-xdr-derive
  +-- onc-xdr
       +-- onc-rpc-client
            +-- onc-rpcbind
            +-- nfs-mount
            |    +-- nfs-v2
            |    +-- nfs-v3  <-- this crate
            +-- nfs-v4
```

## Provenance

Derived from [Vaiz/nfs3](https://github.com/Vaiz/nfs3) (Unlicense / public domain). The test suite includes the XDR definitions printed in RFC 1813. See [NOTICE](NOTICE).

## License

[Apache License 2.0](../../LICENSE)

[RFC 1813]: https://www.rfc-editor.org/rfc/rfc1813
[RFC 2054]: https://www.rfc-editor.org/rfc/rfc2054
[RFC 2623]: https://www.rfc-editor.org/rfc/rfc2623
