//! NFS version 3 -- [RFC 1813], with the MOUNT v3 protocol it depends on.
//!
//! A complete NFSv3 client: all 22 procedures, all wire types, and the MOUNT
//! sideband service that turns an export path into the root file handle
//! everything else starts from.
//!
//! # Layers
//!
//! | Module | What it is |
//! |--------|-----------|
//! | [`wire`] | XDR types transcribed verbatim from the RFC |
//! | [`Nfs3Client`] | One method per procedure, wire types in and out |
//! | [`api`] | Domain types -- file handles, attributes, access bits |
//! | [`Nfs3Error`] | Protocol status codes, classified |
//!
//! Pick a layer by what you are doing. Reading a file wants [`api`]. Sending a
//! deliberately malformed request to see how a server reacts wants [`wire`]
//! and the raw client, which will encode whatever you hand it.
//!
//! # Protocol properties worth knowing
//!
//! Two are load-bearing for anything security-related:
//!
//! * **File handles are bearer tokens.** A handle obtained under one
//!   credential keeps working under any other. A server that checks its
//!   export list only at mount time does not re-check how you got it, so a
//!   handle stolen or guessed gets past that check (RFC 2623 sec. 2.6).
//!   Handles can therefore be reused across identity switches instead of
//!   re-resolving paths, and a handle constructed rather than looked up is
//!   just as valid.
//! * **`ACCESS` is advisory.** The server answers what it believes the caller
//!   may do and is not required to be right (RFC 1813 sec. 3.3.4). It may
//!   permit an operation here and refuse it for real, or the reverse. Confirm
//!   by attempting the operation.
//!
//! [RFC 1813]: https://www.rfc-editor.org/rfc/rfc1813

pub mod api;
pub mod wire;

mod error;
mod raw;

#[expect(deprecated, reason = "re-exported so existing paths keep compiling until the next major release")]
pub use api::CreateMode;
pub use api::{Capped, DirEntry, DirEntryPlus, DirPage, FileAttrs, FileHandle, FileType, FillStats, FsInfo, FsStat, HexError, Listing, NamePage, Nfs3Fault, NfsTime, PathConf, ReadChunk, SpecialFile, WriteAck, WriteStable, access, decode_hex};
pub use error::Nfs3Error;
pub use raw::{DEFAULT_DIR_PAGE, Nfs3Client};
pub use wire::{PROGRAM, VERSION};

/// The MOUNT error, re-exported from `nfs-mount` under its old path.
pub use nfs_mount::MountError;

/// The MOUNT client, re-exported from `nfs-mount` under its old path.
///
/// Only the name is kept: this is [`nfs_mount::MountClient`], so construct it
/// with `MountClient::v3(transport)` (or `new(transport, MountVersion::V3)`)
/// and expect [`nfs_mount::MountedHandle`] from `mnt`. The client that used to
/// live in this crate, with its own constructor and return types, is gone.
/// New code should name `nfs_mount::MountClient` directly.
pub type MountClient<T> = nfs_mount::MountClient<T>;

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
