//! Parallel NFS network scanner.
//!
//! Discovers NFS services across network ranges using async I/O.
//! Architecture: `JoinSet` fan-out gated by a Semaphore. The permit is acquired
//! before each task spawns, so live task count (and memory) is bounded by the
//! concurrency cap rather than the target-list size. `StealthConfig` is honored
//! before every outbound probe (critical rule 10), not once per host.
//!
//! Per-host probe pipeline (3 phases):
//!
//!   Phase 1 -- Port Discovery (parallel via `tokio::join!)`:
//!     RPC port (111 or --rpc-port) TCP [+UDP]   (skipped with --skip-rpc)
//!     NFS port 2049 TCP [+UDP]                   (always)
//!     Extra --nfs-port entries TCP [+UDP]
//!
//!   Phase 2 -- Service Discovery:
//!     A. Portmapper DUMP + GETPORT              (if RPC reachable, !--skip-rpc)
//!     B. NFS port set assembly                  (portmapper + 2049 + --nfs-port)
//!     C. Version probes on reachable NFS ports  (NULL v2/v3, COMPOUND v4)
//!     D. Mountd port discovery                  (portmapper / --mount-port / fallback)
//!
//!   Phase 3 -- Data Collection:
//!     MOUNT v1/v3 EXPORT + MNT + DUMP           (gated on !--skip-mountd)
//!     NFSv4 pseudo-FS READDIR                    (always when v4 confirmed)
//!     RDMA detection                             (rpcbind GETADDR + port 20049)
//!     Assembly -> `HostResult`

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use ipnet::IpNet;
use onc_rpc_client::RpcClient;
use onc_rpc_client::RpcError;
use onc_rpc_client::transport::tokio::TokioIo;
use onc_xdr::Void;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::engine::scan_types::{HostResult, MountPortInfo, NfsPortInfo, PortReachability, TargetSpec, V4ExportEntry, VersionRange};
use crate::proto::auth::Credential;
use crate::proto::mount::NfsMountClient;
use crate::proto::nfs4::compound::Nfs4DirectClient;
use crate::proto::nfs4::types::{ArgOp, CompoundArgs, CompoundBuilder, CompoundRes};
use crate::proto::portmap::PortmapClient;
use crate::util::stealth::StealthConfig;

/// Output from `scan_range` -- results plus metadata about the scan.
#[derive(Debug)]
pub(crate) struct ScanOutput {
    /// Hosts with confirmed NFS (passed skip logic).
    pub results: Vec<HostResult>,
    /// Total number of targets submitted.
    pub total: usize,
    /// True if the scan was interrupted by Ctrl+C (SIGINT).
    pub interrupted: bool,
}

/// Scanner configuration.
#[derive(Debug)]
pub(crate) struct ScanConfig {
    /// Maximum number of hosts to scan simultaneously.
    pub concurrency: usize,
    /// Timeout for each TCP connection probe / RPC call.
    pub timeout: Duration,
    /// Probe all ports over UDP in addition to TCP (`--scan-udp`).
    pub scan_udp: bool,
    /// Additional NFS ports to probe (`--nfs-port`).
    pub nfs_ports: Vec<u16>,
    /// Override mountd port (`--mount-port`).
    pub mount_port: Option<u16>,
    /// Override portmapper/rpcbind port (`--rpc-port`).
    pub rpc_port: Option<u16>,
    /// Skip all portmapper/rpcbind probes (`--skip-rpc`).
    pub skip_rpc: bool,
    /// Skip all MOUNT daemon queries (`--skip-mountd`).
    pub skip_mountd: bool,
    /// Identity presented on MOUNT MNT (`-u`/`-g`/`--hostname`/`--aux-gids`).
    ///
    /// A `sec=sys` mountd answers `MNT3ERR_ACCES` to an AUTH_NONE MNT, so an
    /// anonymous probe misses handles and auth flavors on exports that mount.
    pub credential: Credential,
    /// MOUNT only from a source port below 1024 (`--privileged-port`).
    pub privileged_port: bool,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self { concurrency: 256, timeout: Duration::from_secs(3), scan_udp: false, nfs_ports: vec![], mount_port: None, rpc_port: None, skip_rpc: false, skip_mountd: false, credential: Credential::None, privileged_port: false }
    }
}

/// Parallel NFS scanner.
///
/// Spawns one tokio task per host, bounded by a `Semaphore`.
#[derive(Debug)]
pub(crate) struct Scanner {
    config: ScanConfig,
    stealth: StealthConfig,
    proxy: Option<String>,
}

impl Scanner {
    /// Create a new scanner with the given configuration.
    #[must_use]
    pub(crate) const fn new(config: ScanConfig, stealth: StealthConfig) -> Self {
        Self { config, stealth, proxy: None }
    }

    /// Attach a SOCKS5 proxy so ALL connections are tunnelled.
    #[must_use]
    pub(crate) fn with_proxy(mut self, proxy: String) -> Self {
        self.proxy = Some(proxy);
        self
    }

    /// Scan a list of targets and return results for hosts with confirmed NFS.
    ///
    /// Hosts where no NFS version probe succeeds are omitted.
    /// On SIGINT (Ctrl+C): cancels in-flight workers, returns partial results
    /// collected so far with `interrupted = true`.
    pub(crate) async fn scan_range(&self, targets: Vec<TargetSpec>) -> ScanOutput {
        let total = targets.len();
        let sem = Arc::new(Semaphore::new(self.config.concurrency));
        let nfs_found = Arc::new(AtomicU32::new(0));

        let pb = indicatif::ProgressBar::new(u64::try_from(total).unwrap_or(u64::MAX));
        pb.set_style(indicatif::ProgressStyle::default_bar().template("[*] Scanning  {bar:40.cyan/blue}  {pos}/{len}  ({msg})  [{elapsed_precise} / ~{eta_precise}]").unwrap_or_else(|_| indicatif::ProgressStyle::default_bar()));
        pb.set_message("0 with NFS");

        // Shared result collector -- workers push as they complete.
        let results = Arc::new(tokio::sync::Mutex::new(Vec::<HostResult>::new()));

        // Drive the targets through a JoinSet whose live size is bounded by the
        // semaphore: the permit is acquired BEFORE each task is spawned, so at
        // most `concurrency` tasks (and their ScanJob clones) exist at once and
        // the spawn loop backpressures. Memory therefore scales with the
        // concurrency cap, not the target-list size -- a /8 sweep no longer
        // allocates millions of pending tasks and JoinHandles up front.
        let drive = async {
            let mut join_set: JoinSet<()> = JoinSet::new();
            for target in targets {
                // Block here until a slot frees up -- this is the backpressure.
                let Ok(permit) = Arc::clone(&sem).acquire_owned().await else { break };
                // Reap already-finished tasks so the set stays ~concurrency-sized.
                while join_set.try_join_next().is_some() {}

                let nfs_found = Arc::clone(&nfs_found);
                let results = Arc::clone(&results);
                let pb = pb.clone();
                let job = ScanJob {
                    timeout: self.config.timeout,
                    scan_udp: self.config.scan_udp,
                    nfs_ports: self.config.nfs_ports.clone(),
                    mount_port: self.config.mount_port,
                    rpc_port: self.config.rpc_port,
                    skip_rpc: self.config.skip_rpc,
                    skip_mountd: self.config.skip_mountd,
                    credential: self.config.credential.clone(),
                    privileged_port: self.config.privileged_port,
                    proxy: self.proxy.clone(),
                    stealth: self.stealth.clone(),
                };

                drop(join_set.spawn(async move {
                    let _permit = permit;
                    let result = scan_host(target, job).await;
                    if let Some(r) = result
                        && r.has_nfs()
                    {
                        _ = nfs_found.fetch_add(1, Ordering::Relaxed);
                        results.lock().await.push(r);
                    }
                    pb.set_message(format!("{} with NFS", nfs_found.load(Ordering::Relaxed)));
                    pb.inc(1);
                }));
            }
            // Drain the remainder; a panicked host yields JoinError, which is
            // isolated and ignored here (per-host panic isolation preserved).
            while join_set.join_next().await.is_some() {}
        };

        // Run the driver OR bail on Ctrl+C (SIGINT) -- whichever comes first.
        // On interrupt the `drive` future is dropped, which drops the JoinSet it
        // owns and aborts every still-running probe; results gathered so far are
        // already in the shared collector below.
        let interrupted = tokio::select! {
            () = drive => false,
            _ = tokio::signal::ctrl_c() => true,
        };

        pb.finish_and_clear();
        // All tasks are either complete or aborted -- safe to lock.
        let collected = std::mem::take(&mut *results.lock().await);

        ScanOutput { results: collected, total, interrupted }
    }

    /// Parse target specifications into a flat list of `TargetSpec`.
    ///
    /// Preserves hostnames and deduplicates by IP (first-seen hostname wins).
    pub(crate) fn parse_targets(specs: &[String]) -> anyhow::Result<Vec<TargetSpec>> {
        let mut targets = Vec::new();

        for spec in specs {
            // Check if it's a file path.
            let path = std::path::Path::new(spec.as_str());
            if path.is_file() && (path.extension().is_some_and(|e| e.eq_ignore_ascii_case("txt")) || !spec.contains('/')) {
                let content = std::fs::read_to_string(spec).with_context(|| format!("read targets file {spec}"))?;
                let file_specs: Vec<String> = content.lines().filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#')).map(str::to_owned).collect();
                targets.extend(Self::parse_targets(&file_specs)?);
                continue;
            }

            if let Ok(net) = spec.parse::<IpNet>() {
                for ip in net.hosts() {
                    targets.push(TargetSpec { ip, hostname: None });
                }
            } else if let Ok(ip) = spec.parse::<IpAddr>() {
                targets.push(TargetSpec { ip, hostname: None });
            } else {
                // Assume hostname.
                match format!("{spec}:0").to_socket_addrs() {
                    Ok(addrs) => {
                        for a in addrs {
                            targets.push(TargetSpec { ip: a.ip(), hostname: Some(spec.clone()) });
                        }
                    },
                    Err(e) => tracing::warn!("DNS lookup failed for {spec}: {e}"),
                }
            }
        }

        // IP deduplication: first-seen hostname wins.
        let mut seen = HashSet::new();
        targets.retain(|t| seen.insert(t.ip));
        Ok(targets)
    }
}

/// Per-host scan parameters.
struct ScanJob {
    timeout: Duration,
    scan_udp: bool,
    nfs_ports: Vec<u16>,
    mount_port: Option<u16>,
    rpc_port: Option<u16>,
    skip_rpc: bool,
    skip_mountd: bool,
    credential: Credential,
    privileged_port: bool,
    proxy: Option<String>,
    stealth: StealthConfig,
}

impl ScanJob {
    /// A MOUNT client for this host: fixed `port` when known, else resolved
    /// through the portmapper on `--rpc-port`; always with the operator's
    /// identity, proxy, and source-port policy.
    fn mount_client(&self, port: Option<u16>) -> NfsMountClient {
        let mut mc = port.map_or_else(NfsMountClient::new, NfsMountClient::with_port).with_portmapper(self.rpc_port, self.skip_rpc).with_credential(self.credential.clone());
        if let Some(ref p) = self.proxy {
            mc = mc.with_proxy(p.clone());
        }
        if self.privileged_port { mc.require_privileged() } else { mc }
    }
}

/// The port to pin the MOUNT client to, out of the portmapper's
/// `(version, protocol, port)` registrations for the mount program.
///
/// The client speaks TCP, so only a TCP registration will do. A mount daemon
/// without a fixed port registers one port for TCP and another for UDP, and
/// a TCP connection to the UDP one is refused, which used to cost the scan
/// its export list whenever that entry happened to come first. MOUNT v3 is
/// preferred, since it returns the flavors an export accepts (RFC 1813
/// Appendix I); the lowest port breaks a tie, so the choice is the same on
/// every run.
fn tcp_mount_port(registrations: impl Iterator<Item = (u32, u32, u16)>) -> Option<u16> {
    // IPPROTO_TCP, as the portmapper reports it (RFC 1057 Appendix A).
    const TCP: u32 = 6;
    registrations.filter(|&(_, protocol, _)| protocol == TCP).map(|(version, _, port)| (version != 3, port)).min().map(|(_, port)| port)
}

/// Probe a single host. Returns `None` if no NFS version is confirmed.
///
/// Three-phase pipeline: (1) port discovery with parallel RPC + NFS probes,
/// (2) service discovery via portmapper and version probes, (3) data collection
/// via MOUNT queries and NFSv4 READDIR.  The `--skip-rpc` and `--skip-mountd`
/// flags gate entire sections; `--rpc-port` overrides the portmapper port.
#[expect(clippy::cognitive_complexity, reason = "scanner dispatch coordinates multiple protocol probes")]
async fn scan_host(target: TargetSpec, job: ScanJob) -> Option<HostResult> {
    let start = Instant::now();
    let ip = target.ip;
    tracing::debug!(host = %ip, "scanning host");
    let probe_timeout = job.timeout;
    let rpc_port_num = job.rpc_port.unwrap_or(111);
    let portmap_addr = SocketAddr::new(ip, rpc_port_num);

    // =======================================================================
    // Phase 1: Port Discovery (parallel)
    // =======================================================================
    // Probe RPC and NFS ports concurrently via tokio::join! so a filtered
    // port 111 no longer blocks NFS discovery.  Each TCP connect is bounded
    // by --timeout independently.  StealthConfig is honored before every
    // outbound probe (critical rule 10); wait() is a no-op when delay=0.

    // RPC port probe -- skipped entirely with --skip-rpc.
    let rpc_future = async {
        if job.skip_rpc {
            return (false, false);
        }
        job.stealth.wait().await;
        let tcp = is_port_open(portmap_addr, probe_timeout, job.proxy.as_deref()).await;
        let udp = if job.scan_udp {
            job.stealth.wait().await;
            crate::proto::udp::probe_udp_rpc(portmap_addr, 100_000, 2, probe_timeout).await
        } else {
            false
        };
        (tcp, udp)
    };

    // NFS port 2049 (always probed) + extra --nfs-port entries.
    let nfs_future = async {
        let nfs_2049 = SocketAddr::new(ip, 2049);
        job.stealth.wait().await;
        let tcp_2049 = is_port_open(nfs_2049, probe_timeout, job.proxy.as_deref()).await;
        let udp_2049 = if job.scan_udp {
            job.stealth.wait().await;
            crate::proto::udp::probe_udp_rpc(nfs_2049, 100_003, 3, probe_timeout).await
        } else {
            false
        };

        // Extra ports from --nfs-port (skip 2049 if already covered above).
        let mut extras: Vec<(u16, bool, bool)> = Vec::new();
        for &port in &job.nfs_ports {
            if port == 2049 {
                continue;
            }
            let addr = SocketAddr::new(ip, port);
            job.stealth.wait().await;
            let tcp = is_port_open(addr, probe_timeout, job.proxy.as_deref()).await;
            let udp = if job.scan_udp {
                job.stealth.wait().await;
                crate::proto::udp::probe_udp_rpc(addr, 100_003, 3, probe_timeout).await
            } else {
                false
            };
            extras.push((port, tcp, udp));
        }
        (tcp_2049, udp_2049, extras)
    };

    let ((rpc_tcp, rpc_udp), (nfs_2049_tcp, nfs_2049_udp, extra_port_probes)) = tokio::join!(rpc_future, nfs_future);

    tracing::debug!(host = %ip, rpc_tcp, rpc_udp, nfs_2049_tcp, nfs_2049_udp, "port probes complete");

    let portmap_reachability = if job.skip_rpc { PortReachability::Unreachable } else { PortReachability::from_probes(rpc_tcp, rpc_udp) };
    let portmap_reachable = portmap_reachability.is_reachable();

    // =======================================================================
    // Phase 2: Service Discovery
    // =======================================================================

    // --- Path A: Portmapper DUMP + GETPORT (if RPC reachable AND !skip_rpc) ---
    // PortmapClient connects to its own port, not the one in the address it
    // is handed, so `--rpc-port` has to be set here.
    let portmap = PortmapClient::new(rpc_port_num);
    let portmap = if let Some(ref p) = job.proxy { portmap.with_proxy(p.clone()) } else { portmap };

    // Try TCP DUMP first; fall back to UDP DUMP if TCP is unreachable but UDP is.
    let dump_entries = if !job.skip_rpc && portmap_reachability.has_tcp() {
        job.stealth.wait().await;
        timeout(probe_timeout, portmap.dump(portmap_addr)).await.ok().and_then(Result::ok).unwrap_or_default()
    } else if !job.skip_rpc && rpc_udp {
        job.stealth.wait().await;
        portmap.dump_udp(portmap_addr, probe_timeout).await.unwrap_or_default()
    } else {
        vec![]
    };

    // Extract NFS and MOUNT entries from dump.
    let nfs_from_dump: Vec<(u32, u32, u16)> = dump_entries.iter().filter(|e| e.program == 100_003 && e.port > 0).map(|e| (e.version, e.protocol, e.port)).collect();
    let mount_from_dump: Vec<(u32, u32, u16)> = dump_entries.iter().filter(|e| e.program == 100_005 && e.port > 0).map(|e| (e.version, e.protocol, e.port)).collect();

    // If dump returned nothing and portmapper is reachable, try individual GETPORT queries.
    let (nfs_from_getport, mount_from_getport) = if !job.skip_rpc && nfs_from_dump.is_empty() && portmap_reachable {
        let mut nfs_gp = Vec::new();
        let mut mount_gp = Vec::new();
        for v in [2u32, 3, 4] {
            job.stealth.wait().await;
            let result = if portmap_reachability.has_tcp() { timeout(probe_timeout, portmap.query_port(portmap_addr, 100_003, v)).await.ok().and_then(Result::ok) } else { portmap.query_port_udp(portmap_addr, 100_003, v, probe_timeout).await.ok() };
            if let Some(port) = result
                && port > 0
            {
                nfs_gp.push((v, 6u32, port));
            }
        }
        for v in [1u32, 3] {
            job.stealth.wait().await;
            let result = if portmap_reachability.has_tcp() { timeout(probe_timeout, portmap.query_port(portmap_addr, 100_005, v)).await.ok().and_then(Result::ok) } else { portmap.query_port_udp(portmap_addr, 100_005, v, probe_timeout).await.ok() };
            if let Some(port) = result
                && port > 0
            {
                mount_gp.push((v, 6u32, port));
            }
        }
        (nfs_gp, mount_gp)
    } else {
        (vec![], vec![])
    };

    // --- Path B: NFS port set assembly ---
    // Port 2049 is ALWAYS in the set (not just when portmapper returns nothing).
    // Merge portmapper results + --nfs-port entries + 2049.
    let mut nfs_port_set: HashSet<u16> = HashSet::new();
    _ = nfs_port_set.insert(2049);
    for &(_, _, port) in nfs_from_dump.iter().chain(nfs_from_getport.iter()) {
        _ = nfs_port_set.insert(port);
    }
    for &port in &job.nfs_ports {
        _ = nfs_port_set.insert(port);
    }

    // Build NfsPortInfo from Phase 1 probe results (2049 + extra ports).
    let mut nfs_ports_info: Vec<NfsPortInfo> = Vec::new();
    if nfs_2049_tcp || nfs_2049_udp {
        nfs_ports_info.push(NfsPortInfo { port: 2049, tcp: nfs_2049_tcp, udp: nfs_2049_udp, v2: false, v3: false, v4: false });
    }
    for &(port, tcp, udp) in &extra_port_probes {
        if (tcp || udp) && !nfs_ports_info.iter().any(|p| p.port == port) {
            nfs_ports_info.push(NfsPortInfo { port, tcp, udp, v2: false, v3: false, v4: false });
        }
    }

    // Ports discovered by portmapper that were NOT already probed in Phase 1
    // need fresh TCP/UDP reachability probes now.
    for &port in &nfs_port_set {
        if port == 2049 || job.nfs_ports.contains(&port) {
            continue; // Already probed in Phase 1
        }
        let addr = SocketAddr::new(ip, port);
        job.stealth.wait().await;
        let tcp = is_port_open(addr, probe_timeout, job.proxy.as_deref()).await;
        let udp = if job.scan_udp {
            job.stealth.wait().await;
            crate::proto::udp::probe_udp_rpc(addr, 100_003, 3, probe_timeout).await
        } else {
            false
        };
        if tcp || udp {
            nfs_ports_info.push(NfsPortInfo { port, tcp, udp, v2: false, v3: false, v4: false });
        }
    }

    // --- Path C: Version probes on all reachable NFS ports ---
    let mut hint: Option<VersionRange> = None;

    for port_info in &mut nfs_ports_info {
        if !port_info.tcp {
            continue;
        }
        let addr = SocketAddr::new(ip, port_info.port);
        job.stealth.wait().await;
        let (v2, v3, v4, tcp_hint) = probe_nfs_versions_tcp(addr, probe_timeout, job.proxy.as_deref(), &job.stealth).await;
        port_info.v2 = v2;
        port_info.v3 = v3;
        port_info.v4 = v4;
        if hint.is_none() {
            hint = tcp_hint;
        }
    }

    // UDP version probes.
    if job.scan_udp {
        for port_info in &mut nfs_ports_info {
            if !port_info.udp {
                continue;
            }
            let addr = SocketAddr::new(ip, port_info.port);
            if !port_info.v2 {
                job.stealth.wait().await;
                match onc_rpc_client::transport::udp::call_rpc_udp::<Void, Void>(addr, 100_003, 2, 0, &Void, probe_timeout).await {
                    Ok(Void) => port_info.v2 = true,
                    Err(RpcError::ProgMismatch { low, high }) if hint.is_none() => hint = Some(VersionRange { low, high }),
                    Err(_) => {},
                }
            }
            if !port_info.v3 {
                job.stealth.wait().await;
                match onc_rpc_client::transport::udp::call_rpc_udp::<Void, Void>(addr, 100_003, 3, 0, &Void, probe_timeout).await {
                    Ok(Void) => port_info.v3 = true,
                    Err(RpcError::ProgMismatch { low, high }) if hint.is_none() => hint = Some(VersionRange { low, high }),
                    Err(_) => {},
                }
            }
        }
    }

    {
        let v2 = nfs_ports_info.iter().any(|p| p.v2);
        let v3 = nfs_ports_info.iter().any(|p| p.v3);
        let v4 = nfs_ports_info.iter().any(|p| p.v4);
        tracing::debug!(host = %ip, v2, v3, v4, "NFS versions confirmed");
    }

    // --- Skip logic ---
    // Drop host only when: no NFS port is reachable OR all reachable ports
    // fail version probes.  Do NOT drop when portmapper or mountd is unreachable.
    if !nfs_ports_info.iter().any(NfsPortInfo::any_version) {
        return None;
    }

    // --- Path D: Mountd port discovery ---
    // Sources: portmapper DUMP/GETPORT, --mount-port, fallback probe 2049/20048.
    // Skipped entirely when --skip-mountd.
    let confirmed_v2 = nfs_ports_info.iter().any(|p| p.v2);
    let confirmed_v3 = nfs_ports_info.iter().any(|p| p.v3);

    let mut mountd_ports: HashSet<u16> = HashSet::new();
    if !job.skip_mountd {
        for &(_, _, port) in mount_from_dump.iter().chain(mount_from_getport.iter()) {
            _ = mountd_ports.insert(port);
        }
        if mountd_ports.is_empty() {
            if let Some(mp) = job.mount_port {
                _ = mountd_ports.insert(mp);
            } else {
                // Fallback: probe 2049 and 20048 with MOUNT EXPORT.
                // Port 2049 TCP status is cached from Phase 1 -- avoid re-probing.
                for &port in &[2049u16, 20048] {
                    let port_open = if port == 2049 {
                        nfs_2049_tcp
                    } else {
                        job.stealth.wait().await;
                        is_port_open(SocketAddr::new(ip, port), probe_timeout, job.proxy.as_deref()).await
                    };
                    if port_open {
                        let mc = job.mount_client(Some(port));
                        job.stealth.wait().await;
                        if timeout(probe_timeout, mc.list_exports(portmap_addr)).await.is_ok_and(|r| r.is_ok()) {
                            _ = mountd_ports.insert(port);
                            break;
                        }
                    }
                }
            }
        }
    }

    // Build MountPortInfo for output -- only include versions relevant to
    // confirmed NFS versions (v1=NFSv2, v3=NFSv3). Filter out mountd v2
    // (legacy Linux artifact, not tied to any NFS version).
    let mount_port_infos: Vec<MountPortInfo> = if job.skip_mountd {
        Vec::new()
    } else {
        let mut infos: Vec<MountPortInfo> = Vec::new();
        let all_mount = mount_from_dump.iter().chain(mount_from_getport.iter());
        for &(version, protocol, port) in all_mount {
            if version == 1 && !confirmed_v2 {
                continue;
            }
            if version == 2 {
                continue;
            }
            if version == 3 && !confirmed_v3 {
                continue;
            }
            // Only show TCP mount ports (UDP mountd isn't useful for the scanner).
            if protocol != 6 {
                continue;
            }
            if let Some(info) = infos.iter_mut().find(|i| i.port == port) {
                if !info.versions.contains(&version) {
                    info.versions.push(version);
                }
            } else {
                infos.push(MountPortInfo { port, tcp: true, udp: false, versions: vec![version] });
            }
        }
        infos
    };

    // Build the MOUNT client. When TCP portmapper is down but we discovered the
    // mountd port via UDP DUMP/GETPORT, pin the client to that port so
    // EXPORT and DUMP calls connect directly instead of trying GETPORT
    // through the unreachable TCP portmapper.
    let explicit_mount_port = job.mount_port.or_else(|| {
        if portmap_reachability.has_tcp() {
            return None;
        }
        // Nothing registered for TCP: the port the fallback probe answered
        // on, or failing that the lowest one known, so runs agree.
        tcp_mount_port(mount_from_dump.iter().chain(mount_from_getport.iter()).copied()).or_else(|| mountd_ports.iter().min().copied())
    });
    let mount_client = job.mount_client(explicit_mount_port);

    // =======================================================================
    // Phase 3: Data Collection
    // =======================================================================

    // --- MOUNT queries (gated on !skip_mountd) ---
    let mut os_guess: Option<String> = None;

    // v3 exports -- only query if NFSv3 version probe succeeded and mountd is known.
    let exports_v3 = if !job.skip_mountd && confirmed_v3 && (mount_port_infos.iter().any(|m| m.versions.contains(&3) && m.tcp) || !mountd_ports.is_empty()) {
        job.stealth.wait().await;
        match timeout(probe_timeout, mount_client.list_exports(portmap_addr)).await {
            Ok(Ok(mut exports)) => {
                // Probe MNT per export to discover auth flavors (RFC 1813 Appendix I).
                for entry in &mut exports {
                    job.stealth.wait().await;
                    // Try MOUNT v3 MNT first (returns auth flavors + variable-length handle).
                    if let Ok(Ok(mr)) = timeout(probe_timeout, mount_client.mount(portmap_addr, &entry.path)).await {
                        entry.auth_flavors = mr.auth_flavors;
                        entry.handle_hex = mr.handle.to_hex();
                        if os_guess.is_none() && !mr.handle.as_bytes().is_empty() {
                            let os = crate::engine::file_handle::FileHandleAnalyzer::fingerprint_os(&mr.handle);
                            let fs = crate::engine::file_handle::FileHandleAnalyzer::fingerprint_fs(&mr.handle);
                            os_guess = Some(format!("{os:?}/{fs:?}"));
                        }
                        job.stealth.wait().await;
                        drop(timeout(probe_timeout, mount_client.unmount(portmap_addr, &entry.path)).await);
                    } else {
                        // MOUNT v3 MNT failed -- try v1 MNT as fallback (F-1.6).
                        // v1 returns a 32-byte handle with a different fsid_type encoding.
                        job.stealth.wait().await;
                        if let Ok(Ok(mr)) = timeout(probe_timeout, mount_client.mount_v1(portmap_addr, &entry.path)).await {
                            entry.auth_flavors = mr.auth_flavors;
                            entry.handle_hex = mr.handle.to_hex();
                            if os_guess.is_none() && !mr.handle.as_bytes().is_empty() {
                                let os = crate::engine::file_handle::FileHandleAnalyzer::fingerprint_os(&mr.handle);
                                let fs = crate::engine::file_handle::FileHandleAnalyzer::fingerprint_fs(&mr.handle);
                                os_guess = Some(format!("{os:?}/{fs:?}"));
                            }
                            job.stealth.wait().await;
                            drop(timeout(probe_timeout, mount_client.unmount(portmap_addr, &entry.path)).await);
                        } else {
                            // Both direct MNT v3 and v1 failed -- try CALLIT relay through portmapper.
                            job.stealth.wait().await;
                            if let Ok(Ok(mr)) = timeout(probe_timeout, mount_client.mount_via_callit(portmap_addr, &entry.path)).await {
                                tracing::info!(export = %entry.path, "CALLIT relay succeeded -- mountd saw request from 127.0.0.1");
                                entry.auth_flavors = mr.auth_flavors;
                                entry.handle_hex = mr.handle.to_hex();
                                if os_guess.is_none() && !mr.handle.as_bytes().is_empty() {
                                    let os = crate::engine::file_handle::FileHandleAnalyzer::fingerprint_os(&mr.handle);
                                    let fs = crate::engine::file_handle::FileHandleAnalyzer::fingerprint_fs(&mr.handle);
                                    os_guess = Some(format!("{os:?}/{fs:?}"));
                                }
                            }
                        }
                    }
                }
                Some(exports)
            },
            _ => None,
        }
    } else {
        None
    };

    // v2 exports (via MOUNT v1) -- only query if NFSv2 version probe succeeded.
    let exports_v2 = if !job.skip_mountd && confirmed_v2 && mount_port_infos.iter().any(|m| m.versions.contains(&1)) {
        job.stealth.wait().await;
        match timeout(probe_timeout, mount_client.list_exports_v1(portmap_addr)).await {
            Ok(Ok(mut exports)) => {
                for entry in &mut exports {
                    job.stealth.wait().await;
                    if let Ok(Ok(mr)) = timeout(probe_timeout, mount_client.mount_v1(portmap_addr, &entry.path)).await {
                        entry.auth_flavors = mr.auth_flavors;
                        entry.handle_hex = mr.handle.to_hex();
                        if os_guess.is_none() && !mr.handle.as_bytes().is_empty() {
                            let os = crate::engine::file_handle::FileHandleAnalyzer::fingerprint_os(&mr.handle);
                            let fs = crate::engine::file_handle::FileHandleAnalyzer::fingerprint_fs(&mr.handle);
                            os_guess = Some(format!("{os:?}/{fs:?}"));
                        }
                        job.stealth.wait().await;
                        drop(timeout(probe_timeout, mount_client.unmount(portmap_addr, &entry.path)).await);
                    }
                }
                Some(exports)
            },
            _ => None,
        }
    } else {
        None
    };

    // MOUNT DUMP -- connected clients.
    let mounts = if !job.skip_mountd && (!mountd_ports.is_empty() || mount_port_infos.iter().any(|m| m.tcp)) {
        job.stealth.wait().await;
        match timeout(probe_timeout, mount_client.dump_clients(portmap_addr)).await {
            Ok(Ok(m)) => Some(m),
            _ => None,
        }
    } else {
        None
    };

    // --- RDMA presence detection ---
    let rdma_detected = detect_rdma(ip, probe_timeout, portmap_reachable && portmap_reachability.has_tcp(), &job).await;

    // --- NFSv4 pseudo-FS READDIR (always when v4 confirmed, not gated on MOUNT) ---
    let has_v4 = nfs_ports_info.iter().any(|p| p.v4);
    let exports_v4 = if has_v4 {
        let v4_port = nfs_ports_info.iter().find(|p| p.v4).map_or(2049, |p| p.port);
        let v4_addr = SocketAddr::new(ip, v4_port);
        job.stealth.wait().await;
        let machinename = if let Credential::Sys(sys) = &job.credential { sys.machinename.as_str() } else { "localhost" };
        match timeout(probe_timeout, readdir_v4_pseudo_root(v4_addr, job.proxy.as_deref(), machinename, &job.stealth)).await {
            Ok(Ok(entries)) => Some(entries),
            _ => None,
        }
    } else {
        None
    };

    let export_count = exports_v3.as_ref().map_or(0, Vec::len) + exports_v2.as_ref().map_or(0, Vec::len) + exports_v4.as_ref().map_or(0, Vec::len);
    tracing::debug!(host = %ip, exports = export_count, "exports enumerated");

    // --- Assembly ---
    Some(HostResult { ip, hostname: target.hostname, portmap_reachability, nfs_ports: nfs_ports_info, mount_ports: mount_port_infos, rpc_services: dump_entries, exports_v2, exports_v3, exports_v4, mounts, hint, rdma_detected, os_guess, scan_duration: start.elapsed() })
}

/// Non-blocking TCP probe: returns true if the port accepts connections within timeout.
async fn is_port_open(addr: SocketAddr, probe_timeout: Duration, proxy: Option<&str>) -> bool {
    if let Some(p) = proxy {
        let Ok(proxy_addr) = crate::proto::conn::parse_proxy_addr(p) else { return false };
        timeout(probe_timeout, crate::proto::conn::socks5_connect(proxy_addr, addr)).await.is_ok_and(|r| r.is_ok())
    } else {
        timeout(probe_timeout, TcpStream::connect(addr)).await.is_ok_and(|r| r.is_ok())
    }
}

/// Probe all three NFS versions on a single TCP connection to `addr`.
///
/// Sends NULL v2, NULL v3, and COMPOUND(PUTROOTFH) for v4 sequentially over one
/// TCP connection so only one connect is needed.  Returns `(v2, v3, v4, hint)`.
/// The hint is the first `PROG_MISMATCH` version range seen, if any. The caller
/// waits before the first call; `stealth` paces the second and third.
async fn probe_nfs_versions_tcp(addr: SocketAddr, probe_timeout: Duration, proxy: Option<&str>, stealth: &StealthConfig) -> (bool, bool, bool, Option<VersionRange>) {
    let connect_result = if let Some(p) = proxy {
        let Ok(proxy_addr) = crate::proto::conn::parse_proxy_addr(p) else {
            return (false, false, false, None);
        };
        timeout(probe_timeout, crate::proto::conn::socks5_connect(proxy_addr, addr)).await
    } else {
        timeout(probe_timeout, TcpStream::connect(addr)).await
    };

    let stream = match connect_result {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            tracing::debug!("connect to {addr}: {e}");
            return (false, false, false, None);
        },
        Err(_) => {
            tracing::debug!("connect to {addr}: timeout");
            return (false, false, false, None);
        },
    };

    let mut client = RpcClient::new(TokioIo::new(stream));
    let mut hint: Option<VersionRange> = None;

    // Classifies an RPC result as accepted / PROG_MISMATCH / other failure.
    // On connection-fatal errors, returns `Err(())` to signal that subsequent
    // probes on this socket should be skipped.
    let classify = |result: Result<Void, RpcError>, hint: &mut Option<VersionRange>| -> Result<bool, ()> {
        match result {
            Ok(Void) => Ok(true),
            Err(RpcError::ProgMismatch { low, high }) => {
                if hint.is_none() {
                    *hint = Some(VersionRange { low, high });
                }
                Ok(false)
            },
            Err(ref e) if e.is_connection_reusable() => Ok(false),
            Err(_) => Err(()),
        }
    };

    // NULL v2: program 100003, version 2, proc 0
    let Ok(v2) = classify(client.call::<Void, Void>(100_003, 2, 0, &Void).await, &mut hint) else {
        return (false, false, false, hint);
    };

    // NULL v3: program 100003, version 3, proc 0
    stealth.wait().await;
    let Ok(v3) = classify(client.call::<Void, Void>(100_003, 3, 0, &Void).await, &mut hint) else {
        return (v2, false, false, hint);
    };

    // COMPOUND v4: program 100003, version 4, proc 1.
    // NotFullyParsed means v4 is supported but the reply had trailing bytes
    // we couldn't decode -- still a positive v4 confirmation.
    let v4_args = CompoundArgs { tag: String::new(), minorversion: 0, ops: vec![ArgOp::Putrootfh] };
    stealth.wait().await;
    let v4 = match client.call::<CompoundArgs, CompoundRes>(100_003, 4, 1, &v4_args).await {
        Ok(_) | Err(RpcError::NotFullyParsed { .. }) => true,
        Err(RpcError::ProgMismatch { low, high }) => {
            if hint.is_none() {
                hint = Some(VersionRange { low, high });
            }
            false
        },
        Err(_) => false,
    };

    (v2, v3, v4, hint)
}

/// Enumerate top-level NFSv4 pseudo-FS entries via COMPOUND([PUTROOTFH, READDIR]).
///
/// Tries AUTH_SYS (uid=0, with the operator's `--hostname` as machinename) first
/// since most servers require it for the pseudo-root.
/// Falls back to AUTH_NONE, on a new connection, if AUTH_SYS cannot connect or
/// cannot list the pseudo-root. Every COMPOUND honours `stealth`.
async fn readdir_v4_pseudo_root(addr: SocketAddr, proxy: Option<&str>, machinename: &str, stealth: &StealthConfig) -> anyhow::Result<Vec<V4ExportEntry>> {
    use crate::proto::nfs4::types::ResOpData;

    async fn list_root(client: &mut Nfs4DirectClient) -> anyhow::Result<Vec<String>> {
        let root_fh = client.get_root_fh().await?;
        client.list_dir(&root_fh).await
    }

    // AUTH_SYS with uid=0 (most servers require at least AUTH_SYS for READDIR)
    let sys = match Nfs4DirectClient::connect_with_auth_proxy(addr, 0, 0, machinename, proxy).await {
        Ok(c) => {
            let mut c = c.with_stealth(stealth.clone());
            list_root(&mut c).await.map(|entries| (c, entries))
        },
        Err(e) => Err(e),
    };
    let (mut client, entries) = match sys {
        Ok(found) => found,
        Err(e) => {
            tracing::debug!(%addr, error = %e, "NFSv4 pseudo-root under AUTH_SYS failed; retrying with AUTH_NONE");
            let mut c = Nfs4DirectClient::connect_proxy(addr, proxy).await?.with_stealth(stealth.clone());
            let entries = list_root(&mut c).await?;
            (c, entries)
        },
    };

    // Probe SECINFO per entry to discover auth flavors (RFC 7530 S16.31).
    let mut v4_exports: Vec<V4ExportEntry> = Vec::with_capacity(entries.len());
    for name in entries {
        let auth_flavors = match client.compound(CompoundBuilder::new().putrootfh().secinfo(&name).build()).await {
            Ok(res) if res.status == 0 => res.results.last().and_then(|op| if let ResOpData::SecFlavors(ref f) = op.data { Some(f.iter().map(|e| e.flavor).collect()) } else { None }).unwrap_or_default(),
            _ => Vec::new(),
        };
        v4_exports.push(V4ExportEntry { path: name, auth_flavors });
    }
    Ok(v4_exports)
}

/// Detect RDMA transport availability for NFS.
///
/// Two independent signals:
/// 1. rpcbind v3 GETADDR query for NFS (100003) with "rdma" or "rdma6" netid
///    (RFC 1833 sec. 2.1) -- returns a non-empty universal address when NFS is
///    registered on an RDMA transport.
/// 2. TCP probe on port 20049, the conventional NFS/RDMA port.
///
/// RDMA bypasses the kernel's TCP/IP stack entirely, so NFS traffic over RDMA
/// may not be subject to iptables/nftables host firewalls.
async fn detect_rdma(ip: IpAddr, probe_timeout: Duration, rpcbind_reachable: bool, job: &ScanJob) -> bool {
    // Signal 1: rpcbind GETADDR for RDMA netids.
    if rpcbind_reachable {
        let rpcbind_addr = SocketAddr::new(ip, job.rpc_port.unwrap_or(111));
        for netid in ["rdma", "rdma6"] {
            job.stealth.wait().await;
            if let Ok(Ok(io)) = timeout(probe_timeout, connect_tcp_for_rpcbind(rpcbind_addr, job.proxy.as_deref())).await {
                let mut rb = onc_rpcbind::RpcbindClient::new(io);
                // Query NFS v3 on this netid; any non-empty address means RDMA is registered.
                if let Ok(Ok(ref a)) = timeout(probe_timeout, rb.getaddr(100_003, 3, netid)).await
                    && !a.is_empty()
                {
                    tracing::info!(netid, addr = %a, "RDMA transport detected via rpcbind GETADDR");
                    return true;
                }
            }
        }
    }

    // Signal 2: TCP probe on the conventional NFS/RDMA port (20049).
    let rdma_addr = SocketAddr::new(ip, 20049);
    job.stealth.wait().await;
    if is_port_open(rdma_addr, probe_timeout, job.proxy.as_deref()).await {
        tracing::info!("NFS/RDMA port 20049 open");
        return true;
    }

    false
}

/// Open a TCP connection to the rpcbind port, optionally through a proxy.
///
/// Shared helper for the RDMA detection path -- needs a fresh connection for
/// each rpcbind query because `RpcbindClient` consumes the IO.
async fn connect_tcp_for_rpcbind(addr: SocketAddr, proxy: Option<&str>) -> anyhow::Result<TokioIo<TcpStream>> {
    if let Some(p) = proxy {
        let proxy_addr = crate::proto::conn::parse_proxy_addr(p)?;
        let stream = crate::proto::conn::socks5_connect(proxy_addr, addr).await?;
        Ok(TokioIo::new(stream))
    } else {
        let stream = TcpStream::connect(addr).await?;
        Ok(TokioIo::new(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::tcp_mount_port;

    const TCP: u32 = 6;
    const UDP: u32 = 17;

    /// A mount daemon with no fixed port, as `rpcinfo -p` lists it: each
    /// version on one port for UDP and another for TCP.
    #[test]
    fn the_mount_port_to_pin_is_a_tcp_one() {
        let floating = [(1, UDP, 51_234), (1, TCP, 43_567), (2, UDP, 51_234), (2, TCP, 43_567), (3, UDP, 51_234), (3, TCP, 43_567)];
        assert_eq!(tcp_mount_port(floating.into_iter()), Some(43_567));
        // Whatever order the portmapper lists them in.
        assert_eq!(tcp_mount_port(floating.into_iter().rev()), Some(43_567));
    }

    #[test]
    fn mount_v3_is_preferred_and_udp_alone_is_no_port() {
        assert_eq!(tcp_mount_port([(1, TCP, 600), (3, TCP, 700)].into_iter()), Some(700));
        assert_eq!(tcp_mount_port([(1, TCP, 900), (1, TCP, 600)].into_iter()), Some(600));
        assert_eq!(tcp_mount_port([(3, UDP, 700), (1, UDP, 600)].into_iter()), None);
        assert_eq!(tcp_mount_port(std::iter::empty()), None);
    }
}
