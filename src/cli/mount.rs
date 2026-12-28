//! FUSE-based NFS mount with automatic UID spoofing.
//!
//! Mounts an NFS export as a local FUSE filesystem so the operator can use
//! ordinary tools (ls, find, cp, etc.) without a kernel NFS client.
//! The `mount` subcommand is built for Linux only; on other targets clap does
//! not offer it.

use clap::Parser;

use crate::cli::{H_PERMISSIONS, H_STEALTH, H_TARGET};

/// FUSE-mount an NFS export with transparent UID spoofing.
///
/// The mount surface is version-neutral: it works over NFSv2, NFSv3, or
/// NFSv4, auto-detecting the best available version when `--nfs-version`
/// is omitted. The auto-UID credential ladder and server-side symlink
/// resolution are always on, and the kernel checks no file modes itself, so
/// every request reaches the ladder -- this is a security toolkit, the goal is
/// unobstructed access. Run as root, the mount is open to every local user and
/// passes suid binaries and device nodes through; run as anyone else, it goes
/// through `fusermount3`, belongs to that user alone and is `nosuid,nodev`.
///
/// Cleanup: nfswolf detaches itself once the kernel mount is in place
/// (just like mount(8)) and the FUSE handler runs in a daemon process,
/// so the mount survives the operator's shell exiting.  Always unmount
/// manually:
///   `fusermount3 -u MOUNTPOINT`
///   `umount MOUNTPOINT`           # as root, needs no helper
/// After a SIGKILL or hard panic of the daemon, the kernel may keep the
/// mount in a "Transport endpoint is not connected" state; the same
/// command clears it.
///
/// Examples:
///   nfswolf mount 10.0.0.5:/srv /mnt/x
///   nfswolf mount 10.0.0.5 /mnt/x -e /srv
///   nfswolf mount 10.0.0.5 /mnt/x --handle 01000200...
///   nfswolf mount 10.0.0.5:/srv /mnt/x --nfs-version 4
#[derive(Parser)]
pub(crate) struct MountArgs {
    /// Target host with optional :/export suffix (e.g. 10.0.0.5:/srv)
    #[arg(help_heading = H_TARGET, value_name = "TARGET")]
    pub target: String,

    /// Local mount point (must already exist and be a directory)
    #[arg(help_heading = H_TARGET)]
    pub mountpoint: String,

    /// Export path to mount (mutually exclusive with --handle)
    #[arg(short = 'e', long, group = "source", help_heading = H_TARGET)]
    pub export: Option<String>,

    /// Raw file handle in hex (for escaped mounts)
    #[arg(long, group = "source", help_heading = H_TARGET)]
    pub handle: Option<String>,

    /// Allow write operations (default: read-only)
    #[arg(long, help_heading = H_PERMISSIONS)]
    pub allow_write: bool,

    /// Immediately unmount from server after capturing the handle (stealth).
    /// Rejected with --handle, and a no-op over NFSv4, since neither sends MOUNT.
    #[arg(long, help_heading = H_STEALTH)]
    pub hide: bool,
}

/// Synchronous pre-flight checks that must run BEFORE the binary detaches.
#[cfg(target_os = "linux")]
pub(crate) fn preflight(args: &MountArgs) -> anyhow::Result<()> {
    if args.hide && args.handle.is_some() {
        anyhow::bail!("--hide has no effect with --handle: there is no server-side mount to unmount");
    }
    match std::fs::metadata(&args.mountpoint) {
        Ok(md) if md.is_dir() => Ok(()),
        Ok(_) => anyhow::bail!("mountpoint {} is not a directory", args.mountpoint),
        Err(e) => anyhow::bail!("mountpoint {} unusable: {e}", args.mountpoint),
    }
}

#[cfg(target_os = "linux")]
pub(crate) async fn run(args: MountArgs, globals: &crate::cli::GlobalOpts) -> anyhow::Result<()> {
    use std::net::IpAddr;

    tracing::info!(target = %args.target, mountpoint = %args.mountpoint, "mounting NFS export via FUSE");

    let target = crate::cli::target::parse(&args.target, args.export.as_deref(), args.handle.as_deref(), true)?;
    let host: IpAddr = target.host;

    let version = resolve_mount_version(&args, host, globals).await?;
    match version {
        crate::cli::NfsVersion::V2 => connect_v2_mount(&args, &target, host, globals).await,
        crate::cli::NfsVersion::V3 => connect_v3_mount(&args, &target, host, globals).await,
        crate::cli::NfsVersion::V4(minor) => connect_v4_mount(&args, &target, host, globals, minor).await,
    }
}

// =============================================================================
// Version detection -- reuses the shell's probing logic
// =============================================================================

#[cfg(target_os = "linux")]
async fn resolve_mount_version(args: &MountArgs, host: std::net::IpAddr, globals: &crate::cli::GlobalOpts) -> anyhow::Result<crate::cli::NfsVersion> {
    if let Some(v) = globals.nfs_version {
        return Ok(v);
    }
    // With --handle, infer from the handle format before probing: --handle
    // bypasses MOUNT/portmapper on purpose, so version detection (which probes
    // the portmapper) must not be the first thing it hits. A 32-byte handle is
    // ambiguous and falls through to detection. (Shared with the shell.)
    if let Some(ref hex) = args.handle
        && let Some(v) = crate::cli::shell::infer_version_from_handle(hex)
    {
        if !globals.quiet {
            eprintln!("{}", crate::output::status_info(&format!("Inferred NFSv{v} from the handle format (override with --nfs-version)")));
        }
        return Ok(v);
    }
    crate::cli::shell::detect_nfs_version(host, globals).await
}

// =============================================================================
// Per-version connect + mount
// =============================================================================

#[cfg(target_os = "linux")]
async fn connect_v3_mount(args: &MountArgs, target: &crate::cli::target::Target, host: std::net::IpAddr, globals: &crate::cli::GlobalOpts) -> anyhow::Result<()> {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use crate::cli::probe::make_mount_client;
    use crate::proto::auth::{AuthSys, Credential};
    use crate::proto::circuit::CircuitBreaker;
    use crate::proto::conn::ReconnectStrategy;
    use crate::proto::nfs3::Nfs3Client;
    use crate::proto::nfs3::types::FileHandle;
    use crate::proto::pool::{ConnectionPool, PoolKey};
    use crate::proto::transport::PooledTransport;
    use crate::shell::ops::ShellHandle;
    use crate::shell::v3::V3Ops;
    use crate::util::stealth::StealthConfig;

    let (export, handle_hex) = parse_source(target);
    let addr = SocketAddr::new(host, 111);

    let direct_nfs_port = match (handle_hex.is_some(), globals.nfs_port) {
        (_, Some(p)) => Some(p),
        (true, None) => Some(2049),
        (false, None) => None,
    };

    let root_fh = if let Some(hex) = &handle_hex {
        FileHandle::from_hex(hex)?
    } else {
        let mc = make_mount_client(globals);
        if !globals.quiet {
            eprintln!("{}", crate::output::status_info(&format!("Mounting {host}:{export} (NFSv3)")));
        }
        let mr = mc.mount(addr, &export).await?;
        stealth_unmount(&mc, addr, &export, args.hide, globals.quiet).await;
        mr.handle
    };

    let pool = Arc::new(ConnectionPool::with_opts(globals.connect_opts()));
    let circuit = Arc::new(CircuitBreaker::default_config());
    let gids = crate::cli::probe::build_gid_list(globals.gid, &globals.aux_gids);
    let cred = Credential::Sys(AuthSys::with_groups(globals.uid, globals.gid, &gids, &globals.hostname));
    let pool_key = PoolKey { host: addr, export: export.clone(), uid: globals.uid, gid: globals.gid };
    let stealth = StealthConfig::new(globals.delay, globals.jitter);
    let nfs3 = Arc::new(if let Some(nfs_port) = direct_nfs_port {
        Nfs3Client::new(PooledTransport::new_direct(Arc::clone(&pool), pool_key, Arc::clone(&circuit), stealth, cred, ReconnectStrategy::Persistent, nfs_port))
    } else {
        Nfs3Client::new(PooledTransport::new(Arc::clone(&pool), pool_key, Arc::clone(&circuit), stealth, cred, ReconnectStrategy::Persistent))
    });

    let ops = V3Ops::new(nfs3);
    let root = ShellHandle(root_fh.as_bytes().to_vec());
    do_mount(ops, root, args, host, &export, handle_hex.is_some()).await
}

#[cfg(target_os = "linux")]
async fn connect_v2_mount(args: &MountArgs, target: &crate::cli::target::Target, host: std::net::IpAddr, globals: &crate::cli::GlobalOpts) -> anyhow::Result<()> {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use crate::cli::probe::{make_mount_client, make_v2_client_with_hostname, parse_addr_with_port};
    use crate::proto::nfs3::types::FileHandle;
    use crate::shell::ops::ShellHandle;
    use crate::shell::v2::V2Ops;
    use crate::util::stealth::StealthConfig;

    let (export, handle_hex) = parse_source(target);

    let root_fh = if let Some(hex) = &handle_hex {
        let generic = FileHandle::from_hex(hex).map_err(|e| anyhow::anyhow!("invalid --handle: {e}"))?;
        nfs_v2::wire::Nfs2FileHandle::from_bytes(generic.as_bytes())
    } else {
        let mc = make_mount_client(globals);
        let addr = SocketAddr::new(host, 111);
        if !globals.quiet {
            eprintln!("{}", crate::output::status_info(&format!("Mounting {host}:{export} (MOUNT v1 / NFSv2)")));
        }
        let mr = mc.mount_v1(addr, &export).await?;
        stealth_unmount(&mc, addr, &export, args.hide, globals.quiet).await;
        nfs_v2::wire::Nfs2FileHandle::from_bytes(mr.handle.as_bytes())
    };

    let nfs_port = Some(globals.nfs_port.unwrap_or(2049));
    let addr = parse_addr_with_port(&host.to_string(), nfs_port)?;
    let stealth = StealthConfig::new(globals.delay, globals.jitter);
    let (_pool, _circuit, client) = make_v2_client_with_hostname(addr, &export, globals.uid, globals.gid, &globals.aux_gids, stealth, &globals.connect_opts(), nfs_port, &globals.hostname);
    let client = Arc::new(client);

    let ops = V2Ops::new(client);
    let root = ShellHandle(root_fh.0.to_vec());
    do_mount(ops, root, args, host, &export, handle_hex.is_some()).await
}

#[cfg(target_os = "linux")]
async fn connect_v4_mount(args: &MountArgs, target: &crate::cli::target::Target, host: std::net::IpAddr, globals: &crate::cli::GlobalOpts, minor: nfs_v4::MinorVersion) -> anyhow::Result<()> {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use crate::proto::auth::{AuthSys, Credential};
    use crate::proto::circuit::CircuitBreaker;
    use crate::proto::conn::ReconnectStrategy;
    use crate::proto::nfs4::Nfs4Client as PooledNfs4Client;
    use crate::proto::pool::{ConnectionPool, PoolKey};
    use crate::proto::transport::PooledTransport;
    use crate::shell::ops::ShellHandle;
    use crate::shell::v4::V4Ops;
    use crate::util::stealth::StealthConfig;

    let (export, handle_hex) = parse_source(target);
    let nfs_port = globals.nfs_port.unwrap_or(2049);
    let addr = SocketAddr::new(host, nfs_port);

    if !globals.quiet {
        eprintln!("{}", crate::output::status_info(&format!("Connecting to {host}:{nfs_port} via {minor} (no MOUNT)")));
    }

    let pool = Arc::new(ConnectionPool::with_opts(globals.connect_opts()));
    let circuit = Arc::new(CircuitBreaker::default_config());
    let stealth = StealthConfig::new(globals.delay, globals.jitter);
    let gids = crate::cli::probe::build_gid_list(globals.gid, &globals.aux_gids);
    let cred = Credential::Sys(AuthSys::with_groups(globals.uid, globals.gid, &gids, &globals.hostname));
    let pool_key = PoolKey { host: addr, export: format!("__nfs4__{nfs_port}"), uid: globals.uid, gid: globals.gid };
    let transport = PooledTransport::new_direct(Arc::clone(&pool), pool_key, Arc::clone(&circuit), stealth, cred, ReconnectStrategy::Persistent, nfs_port);
    let client = Arc::new(PooledNfs4Client::new(transport));
    // From NFSv4.1 on nothing but the handshake runs outside a session. It
    // lasts as long as the mount does.
    let session = if minor == nfs_v4::MinorVersion::V40 { None } else { Some(crate::proto::nfs4::SessionGuard::open(&client, minor).await?) };

    let root_fh = if let Some(hex) = &handle_hex {
        if !globals.quiet {
            eprintln!("{}", crate::output::status_info(&format!("Using raw handle (NFSv4): {hex}")));
        }
        ShellHandle::from_hex(hex).map_err(|e| anyhow::anyhow!("invalid --handle: {e}"))?
    } else {
        // Navigate from the pseudo-root into the export path via LOOKUP.
        // PUTROOTFH gives the NFSv4 pseudo-root (/); we need the export
        // directory itself, not the top-level pseudo-FS.
        let components: Vec<&str> = export.trim_matches('/').split('/').filter(|s| !s.is_empty()).collect();
        let fh_bytes = if components.is_empty() {
            client.get_root_fh().await.map_err(|e| anyhow::anyhow!("PUTROOTFH failed: {e}"))?
        } else {
            if !globals.quiet {
                eprintln!("{}", crate::output::status_info(&format!("Navigating to export {export}")));
            }
            client.lookup_fh(&components).await.map_err(|e| anyhow::anyhow!("LOOKUP into {export} failed: {e}"))?
        };
        ShellHandle(fh_bytes)
    };

    let ops = V4Ops::new(client);
    let opens = ops.file_opens();
    let outcome = do_mount(ops, root_fh, args, host, &export, handle_hex.is_some()).await;
    opens.close_all().await;
    if let Some(session) = session {
        session.close().await;
    }
    outcome
}

// =============================================================================
// Shared helpers
// =============================================================================

#[cfg(target_os = "linux")]
fn parse_source(target: &crate::cli::target::Target) -> (String, Option<String>) {
    match &target.source {
        crate::cli::target::Source::Export(p) => (p.clone(), None),
        crate::cli::target::Source::Handle(h) => (String::from("/"), Some(h.clone())),
        crate::cli::target::Source::None => (String::from("/"), None),
    }
}

#[cfg(target_os = "linux")]
async fn stealth_unmount(mc: &crate::proto::mount::NfsMountClient, addr: std::net::SocketAddr, export: &str, hide: bool, quiet: bool) {
    if hide {
        match mc.unmount(addr, export).await {
            Ok(()) => {
                if !quiet {
                    eprintln!("{}", crate::output::status_info("Stealth: unmounted from server"));
                }
            },
            Err(e) => tracing::warn!(error = %e, "stealth UMNT failed; server may still show this client in its mount table"),
        }
    }
}

/// Mount options and local access control for the FUSE session.
///
/// Neither profile sets `default_permissions`. With it the kernel checks file
/// modes against the local caller and refuses before the request reaches the
/// adapter, so the credential ladder never runs for anyone but root.
///
/// Root mounts with mount(2): every local user may use the mount
/// (`allow_other`), and suid binaries and device nodes on the export work
/// (F-4.2, F-4.3). Anyone else mounts through the setuid `fusermount3` helper,
/// which always mounts `nosuid,nodev` and refuses `allow_other` unless
/// `/etc/fuse.conf` sets `user_allow_other`, so that profile asks for neither
/// and the mount is the mounting user's alone.
#[cfg(target_os = "linux")]
fn mount_profile(fs_name: String, privileged: bool, allow_write: bool) -> (Vec<fuser::MountOption>, fuser::SessionACL) {
    use fuser::{MountOption, SessionACL};

    let mut options = vec![MountOption::FSName(fs_name), if allow_write { MountOption::RW } else { MountOption::RO }];
    if privileged {
        options.extend([MountOption::Suid, MountOption::Dev]);
        (options, SessionACL::All)
    } else {
        (options, SessionACL::Owner)
    }
}

#[cfg(target_os = "linux")]
async fn do_mount<O: crate::shell::ops::ShellOps>(ops: O, root_fh: crate::shell::ops::ShellHandle, args: &MountArgs, host: std::net::IpAddr, export: &str, is_handle: bool) -> anyhow::Result<()> {
    use std::path::Path;

    let fs_name = if is_handle { format!("nfswolf:{host}:handle") } else { format!("nfswolf:{host}:{export}") };
    let privileged = rustix::process::geteuid().is_root();
    let (mount_options, acl) = mount_profile(fs_name, privileged, args.allow_write);
    if privileged {
        tracing::warn!("FUSE mount is open to every local user, with suid+dev passthrough for security testing (F-4.2, F-4.3) -- do not use on production systems");
    } else {
        tracing::warn!("unprivileged FUSE mount: only this user can reach it, and suid+dev passthrough is off -- run as root for either");
    }

    let mut config = fuser::Config::default();
    config.mount_options = mount_options;
    config.acl = acl;

    let rt_handle = tokio::runtime::Handle::current();
    let fs = crate::fuse::NfsFuse::new(crate::fuse::NfsFuseConfig { ops, root_fh, allow_write: args.allow_write, rt: rt_handle, mountpoint: args.mountpoint.clone() });

    tracing::info!(mountpoint = %args.mountpoint, "FUSE session active");
    let mountpoint = Path::new(&args.mountpoint).to_path_buf();
    tokio::task::spawn_blocking(move || fuser::mount(fs, &mountpoint, &config)).await??;
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use fuser::{MountOption, SessionACL};

    use super::mount_profile;

    #[test]
    fn no_profile_lets_the_kernel_check_modes() {
        // `default_permissions` would stop a non-root caller before the
        // credential ladder is asked.
        for privileged in [true, false] {
            let (options, _acl) = mount_profile("fs".to_owned(), privileged, true);
            assert!(!options.contains(&MountOption::DefaultPermissions), "privileged={privileged}");
        }
    }

    #[test]
    fn root_opens_the_mount_to_every_user_with_suid_and_dev() {
        let (options, acl) = mount_profile("fs".to_owned(), true, false);
        assert_eq!(acl, SessionACL::All);
        assert!(options.contains(&MountOption::Suid));
        assert!(options.contains(&MountOption::Dev));
    }

    #[test]
    fn unprivileged_asks_for_nothing_the_mount_helper_refuses() {
        // fusermount3 rejects allow_other without user_allow_other, and
        // ignores suid and dev.
        let (options, acl) = mount_profile("fs".to_owned(), false, false);
        assert_eq!(acl, SessionACL::Owner);
        assert!(!options.contains(&MountOption::Suid));
        assert!(!options.contains(&MountOption::Dev));
    }

    #[test]
    fn allow_write_selects_rw() {
        for privileged in [true, false] {
            let (rw, _) = mount_profile("fs".to_owned(), privileged, true);
            let (ro, _) = mount_profile("fs".to_owned(), privileged, false);
            assert!(rw.contains(&MountOption::RW) && !rw.contains(&MountOption::RO));
            assert!(ro.contains(&MountOption::RO) && !ro.contains(&MountOption::RW));
            assert!(rw.contains(&MountOption::FSName("fs".to_owned())));
        }
    }
}
