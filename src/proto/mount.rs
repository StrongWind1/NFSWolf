//! MOUNT protocol client  --  wraps `nfs_v3::MountClient`
//! (RFC 1813 Appendix I).
//!
//! `nfs-mount` provides MNT (get root handle), UMNT, UMNTALL, DUMP, EXPORT.
//! This module adds:
//! - Auth flavor extraction from MNT response (F-1.1)
//! - Per-export host lists from EXPORT, for the analyzer's ACL checks (F-7.1)
//! - Connected client enumeration via DUMP
//! - Stealth unmount after handle acquisition (F-2.5)

use onc_rpc_client::transport::DirectTransport;
use std::net::SocketAddr;

use anyhow::Context as _;
use nfs_v3::MountClient;
use nfs_v3::wire::mount::{dirpath, export_node};
use onc_xdr::Opaque;

use crate::proto::auth::{AuthFlavor, Credential};
use crate::proto::nfs3::types::FileHandle;

/// Result of a successful MNT call.
#[derive(Debug, Clone)]
pub(crate) struct MountResult {
    /// Root file handle for the exported filesystem.
    pub handle: FileHandle,
    /// Authentication flavors advertised by the server.
    ///
    /// Raw u32 values from the MNT response. Known values:
    /// `AUTH_NONE=0`, `AUTH_SYS=1`, `AUTH_SHORT=2`, `RPCSEC_GSS=6`.
    pub auth_flavors: Vec<u32>,
    /// Parsed auth flavor enum values (best-effort; stored for future ACL reporting).
    pub _parsed_flavors: Vec<AuthFlavor>,
}

/// One export with its access control list.
#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
pub(crate) struct ExportEntry {
    /// Exported filesystem path on the server.
    pub path: String,
    /// Hostnames, IP addresses, subnets, or wildcards allowed to mount.
    ///
    /// An empty list means the export is open to all (`*`), but only when
    /// `hosts_known` is set.
    pub allowed_hosts: Vec<String>,
    /// Whether `allowed_hosts` came from a MOUNT EXPORT reply. An export
    /// found through the NFSv4 pseudo-FS has no host list on the wire, so its
    /// empty list says nothing about who may mount it.
    #[serde(skip)]
    pub hosts_known: bool,
    /// Authentication flavors from MNT response (RFC 1813 Appendix I).
    ///
    /// Populated by the scanner's MNT probe if the export is mountable.
    /// Empty if the export was enumerated via EXPORT only (no MNT attempted).
    /// Raw u32 values: `AUTH_NONE=0`, `AUTH_SYS=1`, `AUTH_SHORT=2`,
    /// `AUTH_DH=3`, `RPCSEC_GSS=6`, krb5 pseudo-flavors `390003-390005`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub auth_flavors: Vec<u32>,
    /// File handle hex from MNT response (v3 or v1).
    ///
    /// Populated by the scanner's per-export MNT probe. Empty string if MNT
    /// was not attempted or failed.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub handle_hex: String,
}

/// A client that currently has an export mounted (from `MNTPROC_DUMP`).
#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct MountedClient {
    /// Client hostname (as reported by the server).
    pub hostname: String,
    /// Mount point on the server.
    pub directory: String,
}

/// MOUNT protocol client.
#[derive(Debug, Clone)]
pub(crate) struct NfsMountClient {
    mount_port: Option<u16>,
    /// When true, refuse to fall back to an ephemeral source port. Set when
    /// `--privileged-port` is in effect or when retrying after the server
    /// returned `MNT3ERR_ACCES` from an ephemeral source port.
    privileged_required: bool,
    /// Optional SOCKS5 proxy for all TCP connections.
    proxy: Option<String>,
    /// Portmapper/rpcbind port used to resolve mountd; `None` means 111 (`--rpc-port`).
    rpc_port: Option<u16>,
    /// Never contact the portmapper (`--skip-rpc`): mountd comes from
    /// `mount_port` or the well-known fallback ports.
    skip_rpc: bool,
    /// Credential presented on MNT.
    ///
    /// Not decorative: a mountd configured `sec=sys` answers `MNT3ERR_ACCES`
    /// to an AUTH_NONE request, so an unauthenticated MNT fails against
    /// exports that would otherwise mount. It is also what puts the spoofed
    /// `--hostname` into the server's rmtab and logs.
    credential: Credential,
}

impl NfsMountClient {
    /// Create a mount client that resolves the mount port via portmapper.
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self { mount_port: None, privileged_required: false, proxy: None, rpc_port: None, skip_rpc: false, credential: Credential::None }
    }

    /// Create a mount client with a fixed mount port (bypasses portmapper).
    #[must_use]
    pub(crate) const fn with_port(port: u16) -> Self {
        Self { mount_port: Some(port), privileged_required: false, proxy: None, rpc_port: None, skip_rpc: false, credential: Credential::None }
    }

    /// Force this client to bind a privileged source port (<1024) only.
    /// `connect()` will return an error rather than fall back to ephemeral.
    #[must_use]
    pub(crate) const fn require_privileged(mut self) -> Self {
        self.privileged_required = true;
        self
    }

    /// Present `credential` on MNT rather than mounting anonymously.
    #[must_use]
    pub(crate) fn with_credential(mut self, credential: Credential) -> Self {
        self.credential = credential;
        self
    }

    pub(crate) fn with_proxy(mut self, proxy: String) -> Self {
        self.proxy = Some(proxy);
        self
    }

    /// Resolve mountd through the portmapper on `rpc_port` (`None` = 111),
    /// or, when `skip_rpc` is set, never contact the portmapper at all.
    #[must_use]
    pub(crate) const fn with_portmapper(mut self, rpc_port: Option<u16>, skip_rpc: bool) -> Self {
        self.rpc_port = rpc_port;
        self.skip_rpc = skip_rpc;
        self
    }

    /// Portmapper client on the configured port, through the proxy if one is set.
    fn portmap(&self) -> crate::proto::portmap::PortmapClient {
        let pm = crate::proto::portmap::PortmapClient::new(self.rpc_port.unwrap_or(onc_rpcbind::PMAP_PORT));
        match &self.proxy {
            Some(p) => pm.with_proxy(p.clone()),
            None => pm,
        }
    }

    /// Resolve the mountd port for MOUNT `version`.
    ///
    /// A fixed `--mount-port` wins. With the portmapper skipped, the
    /// well-known mountd ports are probed instead; otherwise the portmapper
    /// is asked (`PMAPPROC_GETPORT`, RFC 1057 Appendix A).
    async fn mount_port_for(&self, addr: SocketAddr, version: u32) -> anyhow::Result<u16> {
        if let Some(p) = self.mount_port {
            return Ok(p);
        }
        if self.skip_rpc {
            return self.probe_mountd_fallback(addr).await.context("portmapper skipped (--skip-rpc) and mountd not found on the fallback ports (2049, 20048) -- use --mount-port to specify it");
        }
        // MOUNT is RPC program 100005 (RFC 1813 Appendix I).
        self.portmap().query_port(addr, 100_005, version).await
    }

    /// Open a TCP connection to mountd at `mount_addr`.
    ///
    /// Through the SOCKS5 proxy when one is set (the proxy picks the source
    /// port, so privileged binding is moot). Otherwise from a privileged
    /// source port, falling back to an ephemeral one unless
    /// `privileged_required` is set.
    async fn open_mountd(&self, mount_addr: SocketAddr) -> anyhow::Result<crate::proto::conn::NfsIo> {
        if let Some(ref p) = self.proxy {
            let proxy_addr = crate::proto::conn::parse_proxy_addr(p)?;
            let stream = crate::proto::conn::socks5_connect(proxy_addr, mount_addr).await.with_context(|| format!("SOCKS5 connect to mountd at {mount_addr} via {p}"))?;
            Ok(onc_rpc_client::transport::tokio::TokioIo::new(stream))
        } else if self.privileged_required {
            connect_privileged_only(mount_addr).await.with_context(|| format!("connect to mountd at {mount_addr} (privileged-only)"))
        } else {
            connect_privileged_or_fallback(mount_addr).await.with_context(|| format!("connect to mountd at {mount_addr}"))
        }
    }

    /// Mount via `PMAPPROC_CALLIT` relay (RFC 1057 Appendix A, proc 5).
    ///
    /// Relays the MNT request through the portmapper so mountd sees the
    /// request originating from 127.0.0.1. Bypasses IP-based export ACLs
    /// on systems where localhost is allowed or where CALLIT forwarding is
    /// not restricted. Tries v3 MNT first, falls back to v1.
    pub(crate) async fn mount_via_callit(&self, addr: SocketAddr, export: &str) -> anyhow::Result<MountResult> {
        // CALLIT is a portmapper procedure; there is no way to relay without it.
        anyhow::ensure!(!self.skip_rpc, "CALLIT relay needs the portmapper, which --skip-rpc disables");
        let pm = self.portmap();
        match pm.callit_mount(addr, export).await {
            Ok(r) => Ok(r),
            Err(e) => {
                tracing::debug!(%addr, %export, "CALLIT MOUNT v3 failed ({e}), trying v1");
                pm.callit_mount_v1(addr, export).await
            },
        }
    }

    /// Mount an export and return the root file handle + auth flavors.
    ///
    /// Calls `MNTPROC_MNT`. Auth flavors reveal whether the server supports
    /// Kerberos or only AUTH_SYS (F-1.1).
    ///
    /// On `MNT3ERR_ACCES` (13) from an ephemeral source port, retries once
    /// with `privileged_required = true`. Most servers enforce the `secure`
    /// option (RFC 2623 sec. 2.1) by rejecting MNT calls from ports at
    /// or above 1024; if the privileged-port pool was exhausted on the
    /// first connect (`TIME_WAIT` pile-up, transient bind contention) we
    /// silently fall back to ephemeral and the server then rejects us.
    /// The retry path runs the privileged scan again with the
    /// eager-fallback path disabled, which is the same behaviour that
    /// `--privileged-port` requests explicitly.
    pub(crate) async fn mount(&self, addr: SocketAddr, export: &str) -> anyhow::Result<MountResult> {
        match self.mount_once(addr, export).await {
            Ok(r) => Ok(r),
            Err(e) if self.privileged_required => Err(e),
            Err(e) => {
                if downcast_mnt_acces(&e) {
                    tracing::info!(%addr, %export, "MNT returned ACCES from ephemeral source port; retrying with privileged-only");
                    let priv_client = Self { privileged_required: true, ..self.clone() };
                    priv_client.mount_once(addr, export).await.with_context(|| format!("MNT {export} (privileged retry)"))
                } else {
                    Err(e)
                }
            },
        }
    }

    /// Single MNT attempt without the auto-retry wrapper.
    async fn mount_once(&self, addr: SocketAddr, export: &str) -> anyhow::Result<MountResult> {
        tracing::debug!(%addr, export, "MOUNT v3 MNT");
        let client = self.connect(addr).await?;
        let path = dirpath(Opaque::owned(export.as_bytes().to_vec()));
        let res = client.v3_mnt(path).await.with_context(|| format!("MNT {export}"))?;
        let handle = FileHandle::from_bytes(res.fhandle.0.as_ref());
        let parsed_flavors = res.auth_flavors.iter().map(|&f| parse_flavor(f)).collect();
        Ok(MountResult { handle, auth_flavors: res.auth_flavors, _parsed_flavors: parsed_flavors })
    }

    /// Mount an NFSv2 export via MOUNT v1 MNT (program 100005, version 1, proc 1).
    ///
    /// Returns a fixed 32-byte file handle (RFC 1094 Appendix A). MOUNT v1 has
    /// no auth flavors in the response, so we return AUTH_SYS as the assumed
    /// flavor (v2 servers predate auth flavor negotiation).
    pub(crate) async fn mount_v1(&self, addr: SocketAddr, export: &str) -> anyhow::Result<MountResult> {
        match self.mount_v1_once(addr, export).await {
            Ok(r) => Ok(r),
            Err(e) if self.privileged_required => Err(e),
            Err(e) => {
                if downcast_mnt_acces(&e) {
                    tracing::info!(%addr, %export, "MNT v1 returned ACCES; retrying with privileged-only");
                    let priv_client = Self { privileged_required: true, ..self.clone() };
                    priv_client.mount_v1_once(addr, export).await.with_context(|| format!("MNT v1 {export} (privileged retry)"))
                } else {
                    Err(e)
                }
            },
        }
    }

    /// Single v1 MNT attempt.
    async fn mount_v1_once(&self, addr: SocketAddr, export: &str) -> anyhow::Result<MountResult> {
        use onc_rpc_client::rpc::RpcClient;

        tracing::debug!(%addr, export, "MOUNT v1 MNT");
        let port = self.mount_port_for(addr, 1).await.with_context(|| "GETPORT for MOUNT v1")?;
        let mount_addr = SocketAddr::new(addr.ip(), port);
        let io = self.open_mountd(mount_addr).await?;
        let opaque = self.credential.to_opaque_auth();
        let mut rpc = RpcClient::new_with_auth(io, opaque, onc_rpc_client::rpc::opaque_auth::default());

        // MOUNT v1 MNT: program=100005, version=1, proc=1
        // args = dirpath (XDR string), result = fhstatus (u32 status + opaque[32])
        let path = dirpath(Opaque::owned(export.as_bytes().to_vec()));
        let result: FhStatus = rpc.call(100_005, 1, 1, &path).await.with_context(|| format!("MNT v1 {export}"))?;
        if result.status != 0 {
            anyhow::bail!("MNT v1 {export}: status {}", result.status);
        }
        let handle = FileHandle::from_bytes(&result.fhandle);
        Ok(MountResult { handle, auth_flavors: vec![1], _parsed_flavors: vec![AuthFlavor::Sys] })
    }

    /// Attempt MOUNT MNT from an unprivileged source port (>= 1024), and
    /// return the port the request went out from.
    ///
    /// If the server accepts, the `insecure` export option is active (F-7.2).
    /// If rejected (`MNT3ERR_ACCES`), the default `secure` option is enforced.
    /// Proxied connections are not meaningful for this test because the proxy
    /// controls the outbound source port.
    ///
    /// A mount that succeeds is undone on the same connection, so the probe
    /// leaves no entry in the server's mount table.
    pub(crate) async fn mount_unprivileged(&self, addr: SocketAddr, export: &str) -> anyhow::Result<u16> {
        tracing::debug!(%addr, export, "MOUNT insecure-port probe");
        let port = self.mount_port_for(addr, 3).await.with_context(|| "GETPORT for MOUNT v3 (insecure probe)")?;
        let mount_addr = SocketAddr::new(addr.ip(), port);
        let (io, source_port) = connect_unprivileged(mount_addr).await.with_context(|| format!("connect to mountd at {mount_addr} from an unprivileged port"))?;
        let client = MountClient::v3(DirectTransport::with_auth(io, self.credential.to_opaque_auth(), onc_rpc_client::rpc::opaque_auth::default()));
        let path = || dirpath(Opaque::owned(export.as_bytes().to_vec()));
        let _mounted = client.v3_mnt(path()).await.with_context(|| format!("MNT {export} (unprivileged)"))?;
        // Best effort: the verdict is in, and a failed UMNT changes nothing
        // about it.
        drop(client.umnt(path()).await);
        Ok(source_port)
    }

    /// Unmount an export (`MNTPROC_UMNT`) for stealth cleanup (F-2.5).
    pub(crate) async fn unmount(&self, addr: SocketAddr, export: &str) -> anyhow::Result<()> {
        tracing::debug!(%addr, export, "MOUNT v3 UMNT");
        let client = self.connect(addr).await?;
        let path = dirpath(Opaque::owned(export.as_bytes().to_vec()));
        client.umnt(path).await.with_context(|| format!("UMNT {export}"))
    }

    /// Unmount an export via MOUNT v1 UMNT (program 100005, version 1, proc 3).
    ///
    /// `unmount()` connects at MOUNT v3; this variant connects at version 1 so
    /// the server's v1 rmtab entry is also cleaned up. Best-effort: callers
    /// should drop the result.
    pub(crate) async fn unmount_v1(&self, addr: SocketAddr, export: &str) -> anyhow::Result<()> {
        use onc_rpc_client::rpc::RpcClient;

        tracing::debug!(%addr, export, "MOUNT v1 UMNT");
        let port = self.mount_port_for(addr, 1).await.with_context(|| "GETPORT for MOUNT v1 UMNT")?;
        let mount_addr = SocketAddr::new(addr.ip(), port);
        let io = self.open_mountd(mount_addr).await?;
        let opaque = self.credential.to_opaque_auth();
        let mut rpc = RpcClient::new_with_auth(io, opaque, onc_rpc_client::rpc::opaque_auth::default());

        // MOUNT v1 UMNT: program=100005, version=1, proc=3
        // args = dirpath (XDR string), result = void
        let path = dirpath(Opaque::owned(export.as_bytes().to_vec()));
        let _: onc_xdr::Void = rpc.call(100_005, 1, 3, &path).await.with_context(|| format!("UMNT v1 {export}"))?;
        Ok(())
    }

    /// Remove all mount entries for this client via MOUNT v3 UMNTALL
    /// (`MNTPROC3_UMNTALL`, proc 4, RFC 1813 Appendix I sec. 5.2.4).
    ///
    /// Clears every rmtab entry whose client identity matches the caller.
    /// Best-effort: callers should drop the result.
    pub(crate) async fn unmount_all(&self, addr: SocketAddr) -> anyhow::Result<()> {
        tracing::debug!(%addr, "MOUNT v3 UMNTALL");
        let client = self.connect(addr).await?;
        client.umntall().await.context("UMNTALL")
    }

    /// Remove all mount entries via MOUNT v1 UMNTALL (program 100005, version 1,
    /// proc 4, RFC 1094 Appendix A sec. A.5.5).
    ///
    /// `unmount_all()` connects at MOUNT v3; this variant connects at version 1
    /// so the server's v1 rmtab entries are also cleaned up. Best-effort: callers
    /// should drop the result.
    pub(crate) async fn unmount_all_v1(&self, addr: SocketAddr) -> anyhow::Result<()> {
        use onc_rpc_client::rpc::RpcClient;

        tracing::debug!(%addr, "MOUNT v1 UMNTALL");
        let port = self.mount_port_for(addr, 1).await.with_context(|| "GETPORT for MOUNT v1 UMNTALL")?;
        let mount_addr = SocketAddr::new(addr.ip(), port);
        let io = self.open_mountd(mount_addr).await?;
        let opaque = self.credential.to_opaque_auth();
        let mut rpc = RpcClient::new_with_auth(io, opaque, onc_rpc_client::rpc::opaque_auth::default());

        // MOUNT v1 UMNTALL: program=100005, version=1, proc=4
        // args = void, result = void
        let _: onc_xdr::Void = rpc.call(100_005, 1, 4, &onc_xdr::Void).await.context("UMNTALL v1")?;
        Ok(())
    }

    /// List all exports with their ACLs via MOUNT v3 EXPORT (`MNTPROC_EXPORT`).
    ///
    /// A wildcard or empty `allowed_hosts` list means the export is world-accessible (F-7.1).
    /// This queries MOUNT version 3 -- for NFSv2 exports, use `list_exports_v1()`.
    pub(crate) async fn list_exports(&self, addr: SocketAddr) -> anyhow::Result<Vec<ExportEntry>> {
        tracing::debug!(%addr, "MOUNT v3 EXPORT");
        let client = self.connect(addr).await?;
        let exports = client.export().await.context("MNTPROC_EXPORT v3")?;
        let entries: Vec<ExportEntry> = exports.into_inner().into_iter().map(export_entry_from).collect();
        tracing::debug!(%addr, exports = entries.len(), "MOUNT v3 EXPORT response");
        Ok(entries)
    }

    /// List NFSv2 exports via MOUNT v1 EXPORT (program 100005, version 1, proc 5).
    ///
    /// `connect()` builds a version 3 `MountClient`.  This method issues a
    /// raw RPC call with version 1 and deserializes using the same `exports` XDR
    /// type (the wire format is identical between v1 and v3 EXPORT -- only the
    /// version number in the RPC header differs).
    ///
    /// MOUNT v1 EXPORT returns the NFSv2 export list; MOUNT v3 EXPORT returns
    /// the NFSv3 export list.  These are usually identical but CAN differ.
    pub(crate) async fn list_exports_v1(&self, addr: SocketAddr) -> anyhow::Result<Vec<ExportEntry>> {
        use nfs_mount::wire::exports;
        use onc_rpc_client::rpc::RpcClient;
        use onc_xdr::Void;

        tracing::debug!(%addr, "MOUNT v1 EXPORT");
        let port = self.mount_port_for(addr, 1).await.with_context(|| "GETPORT for MOUNT v1")?;
        let mount_addr = SocketAddr::new(addr.ip(), port);
        // Honour the secure-port logic the rest of NfsMountClient uses: privileged
        // source port (<1024) first, no fallback when `privileged_required` is set;
        // the proxy controls its own outbound port so it bypasses privileged binding.
        let io = self.open_mountd(mount_addr).await?;
        // RPC call: program=100005, version=1, proc=5 (EXPORT), args=Void
        let mut rpc = RpcClient::new(io);
        let result: exports<'_, '_> = rpc.call(100_005, 1, 5, &Void).await.context("MOUNT v1 EXPORT")?;
        Ok(result.into_inner().into_iter().map(export_entry_from).collect())
    }

    /// List connected clients via `MNTPROC_DUMP`.
    ///
    /// Returns hosts that currently have an export mounted.
    pub(crate) async fn dump_clients(&self, addr: SocketAddr) -> anyhow::Result<Vec<MountedClient>> {
        tracing::debug!(%addr, "MOUNT v3 DUMP");
        let client = self.connect(addr).await?;
        let dump = client.dump().await.context("MNTPROC_DUMP")?;
        let clients: Vec<MountedClient> = dump.into_inner().into_iter().map(|b| MountedClient { hostname: bytes_to_string(b.ml_hostname.0.as_ref()), directory: bytes_to_string(b.ml_directory.0.as_ref()) }).collect();
        tracing::debug!(%addr, clients = clients.len(), "MOUNT v3 DUMP response");
        Ok(clients)
    }

    /// List connected clients via MOUNT v1 `MNTPROC_DUMP` (program 100005, version 1, proc 2).
    ///
    /// The wire format (mountlist) is identical between v1 and v3; only the RPC
    /// version header differs.  Follows the same connection pattern as `list_exports_v1`.
    pub(crate) async fn dump_clients_v1(&self, addr: SocketAddr) -> anyhow::Result<Vec<MountedClient>> {
        use nfs_mount::wire::mountlist;
        use onc_rpc_client::rpc::RpcClient;
        use onc_xdr::Void;

        tracing::debug!(%addr, "MOUNT v1 DUMP");
        let port = self.mount_port_for(addr, 1).await.with_context(|| "GETPORT for MOUNT v1")?;
        let mount_addr = SocketAddr::new(addr.ip(), port);
        let io = self.open_mountd(mount_addr).await?;
        // RPC call: program=100005, version=1, proc=2 (DUMP), args=Void
        let mut rpc = RpcClient::new(io);
        let result: mountlist<'_, '_> = rpc.call(100_005, 1, 2, &Void).await.context("MOUNT v1 DUMP")?;
        Ok(result.into_inner().into_iter().map(|b| MountedClient { hostname: bytes_to_string(b.ml_hostname.0.as_ref()), directory: bytes_to_string(b.ml_directory.0.as_ref()) }).collect())
    }

    /// Open a TCP connection to the mount daemon.
    ///
    /// When a SOCKS5 proxy is configured, the portmapper query and mount
    /// connection are both tunnelled through it. Privileged source port
    /// binding is impossible via proxy (the proxy controls outbound ports),
    /// so the privileged port logic is bypassed in that case.
    ///
    /// Without a proxy, tries privileged source ports (300-1023) first since
    /// most NFS servers require `secure` (source port < 1024). Falls back to
    /// an ephemeral port if privileged binding fails AND `privileged_required`
    /// is unset (e.g., not running as root).
    async fn connect(&self, addr: SocketAddr) -> anyhow::Result<MountClient<DirectTransport<crate::proto::conn::NfsIo>>> {
        let port = match self.mount_port_for(addr, 3).await {
            Ok(p) => p,
            // Only a portmapper failure lands here: a fixed --mount-port cannot
            // fail, and a skipped portmapper already went to the fallback ports.
            Err(e) if self.mount_port.is_none() && !self.skip_rpc => {
                tracing::info!(%addr, error = %e, "portmapper unavailable, trying mountd on well-known fallback ports");
                self.probe_mountd_fallback(addr).await.with_context(|| format!("portmapper unavailable and mountd not found on fallback ports (2049, 20048) -- use --mount-port to specify manually\n  portmapper error: {e}"))?
            },
            Err(e) => return Err(e),
        };
        let mount_addr = SocketAddr::new(addr.ip(), port);
        let io = self.open_mountd(mount_addr).await?;
        Ok(MountClient::v3(DirectTransport::with_auth(io, self.credential.to_opaque_auth(), onc_rpc_client::rpc::opaque_auth::default())))
    }

    /// Try well-known mountd ports when portmapper is unavailable.
    ///
    /// Linux mountd typically uses random high ports (requires portmapper), but
    /// Windows NFS multiplexes mountd on port 2049 and some Linux installations
    /// use the fixed port 20048 (common in RHEL/Fedora nfs-utils configs).
    /// We attempt an EXPORT call on each candidate to confirm it speaks MOUNT.
    async fn probe_mountd_fallback(&self, addr: SocketAddr) -> anyhow::Result<u16> {
        const FALLBACK_PORTS: &[u16] = &[2049, 20048];
        for &port in FALLBACK_PORTS {
            let mount_addr = SocketAddr::new(addr.ip(), port);
            let io_result = if let Some(ref p) = self.proxy {
                let proxy_addr = crate::proto::conn::parse_proxy_addr(p)?;
                crate::proto::conn::socks5_connect(proxy_addr, mount_addr).await.map(onc_rpc_client::transport::tokio::TokioIo::new)
            } else {
                use onc_rpc_client::transport::net::Connector as _;
                onc_rpc_client::transport::tokio::TokioConnector.connect(mount_addr).await
            };
            let Ok(io) = io_result else { continue };
            let mc = MountClient::v3(DirectTransport::new(io));
            if mc.export().await.is_ok() {
                tracing::info!(%addr, port, "mountd found on fallback port");
                return Ok(port);
            }
        }
        anyhow::bail!("mountd not reachable on fallback ports {FALLBACK_PORTS:?}")
    }
}

impl Default for NfsMountClient {
    fn default() -> Self {
        Self::new()
    }
}

/// Returns true when `err` was caused by `MNT3ERR_ACCES` (13) from the server.
///
/// Used to decide whether to retry with a privileged source port.
/// We walk the anyhow source chain because `mount_once` wraps the raw
/// `nfs_mount::MountError` with a `with_context`.
fn downcast_mnt_acces(err: &anyhow::Error) -> bool {
    use nfs_mount::MountError;
    use nfs_mount::wire::mountstat3;
    err.chain().any(|cause| matches!(cause.downcast_ref::<MountError<onc_rpc_client::RpcError>>(), Some(MountError::Status(mountstat3::MNT3ERR_ACCES))))
}

/// Connect to `addr` from a privileged source port (300-1023), falling back to ephemeral.
///
/// Only `AddrInUse` advances to the next port, which protects against
/// `TIME_WAIT` pile-up on busy hosts that would otherwise eat the privileged
/// range and silently slide us onto an ephemeral port. `PermissionDenied`
/// (no `CAP_NET_BIND_SERVICE` and not root) and destination-side errors
/// (refused, reset, timed out), which every source port would hit alike, end
/// the privileged pass at once.
async fn connect_privileged_or_fallback(addr: SocketAddr) -> std::io::Result<crate::proto::conn::NfsIo> {
    use onc_rpc_client::transport::net::Connector as _;
    use onc_rpc_client::transport::tokio::TokioConnector;

    const RANGE_START: u16 = 300;
    const RANGE_END: u16 = 1024;
    const RANGE_LEN: u16 = RANGE_END - RANGE_START;
    let offset: u16 = rand::random::<u16>() % RANGE_LEN;

    for i in 0..RANGE_LEN {
        let local_port = RANGE_START + (offset + i) % RANGE_LEN;
        match TokioConnector.connect_with_port(addr, local_port).await {
            Ok(io) => return Ok(io),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                tracing::debug!(%addr, "no privilege to bind <1024, falling back to ephemeral");
                break;
            },
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                tracing::trace!(%addr, port = local_port, "source port in use, trying next");
            },
            Err(e) => {
                tracing::debug!(%addr, %e, "destination connect failed, not retrying other source ports");
                break;
            },
        }
    }
    tracing::info!(%addr, "privileged port binding failed, falling back to ephemeral port -- server may reject with EACCES");
    TokioConnector.connect(addr).await
}

/// Connect to `addr` from a privileged source port only -- never falls back.
///
/// Used by `--privileged-port` and by the auto-retry path on
/// `MNT3ERR_ACCES`. Returns the last error if every port in 300-1023
/// fails to bind/connect.
async fn connect_privileged_only(addr: SocketAddr) -> std::io::Result<crate::proto::conn::NfsIo> {
    use onc_rpc_client::transport::net::Connector as _;
    use onc_rpc_client::transport::tokio::TokioConnector;

    const RANGE_START: u16 = 300;
    const RANGE_END: u16 = 1024;
    const RANGE_LEN: u16 = RANGE_END - RANGE_START;
    let offset: u16 = rand::random::<u16>() % RANGE_LEN;

    let mut last_err: Option<std::io::Error> = None;
    for i in 0..RANGE_LEN {
        let local_port = RANGE_START + (offset + i) % RANGE_LEN;
        match TokioConnector.connect_with_port(addr, local_port).await {
            Ok(io) => return Ok(io),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Err(e),
            Err(e) => {
                tracing::trace!(%addr, port = local_port, %e, "privileged-only mountd connect failed, trying next port");
                last_err = Some(e);
            },
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("privileged source port range 300-1023 exhausted")))
}

/// Connect to `addr` from an unprivileged source port for F-7.2 `insecure`
/// detection, returning the connection and the port it left from.
///
/// The system picks the port. A fixed one can be used once: this used to
/// bind 1024, and the probe of the next export, to the same mount daemon a
/// moment later, found the address still in use and learned nothing. A port
/// the system picks is above 1023 unless the host's ephemeral range was set
/// to start lower, and from a privileged port the probe would show nothing,
/// so that case is refused.
async fn connect_unprivileged(addr: SocketAddr) -> std::io::Result<(crate::proto::conn::NfsIo, u16)> {
    let stream = tokio::net::TcpStream::connect(addr).await?;
    let source_port = stream.local_addr()?.port();
    if source_port < 1024 {
        return Err(std::io::Error::other(format!("the system chose source port {source_port}, which is privileged")));
    }
    stream.set_nodelay(true)?;
    Ok((onc_rpc_client::transport::tokio::TokioIo::new(stream), source_port))
}

/// Convert raw auth flavor u32 to the `AuthFlavor` enum.
const fn parse_flavor(raw: u32) -> AuthFlavor {
    AuthFlavor::from_u32(raw)
}

/// Convert an `export_node` to our `ExportEntry`.
fn export_entry_from(node: export_node<'_, '_>) -> ExportEntry {
    let path = bytes_to_string(node.ex_dir.0.as_ref());
    let allowed_hosts = node.ex_groups.into_inner().into_iter().map(|n| bytes_to_string(n.0.as_ref())).collect();
    ExportEntry { path, allowed_hosts, hosts_known: true, auth_flavors: Vec::new(), handle_hex: String::new() }
}

/// Decode XDR bytes to a UTF-8 string, replacing invalid bytes with `?`.
fn bytes_to_string(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Re-use the MOUNT v1 MNT response from nfs-mount.
use nfs_mount::wire::FhStatus;
