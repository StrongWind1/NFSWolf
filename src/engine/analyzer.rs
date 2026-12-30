//! Security analysis engine.
//!
//! Performs deep security checks against a single NFS server. It emits
//! 43 of the 62 findings documented under `docs/security/`; the rest are
//! DoS (out of scope) or need manual testing.
//!
//! File access tests are generic  --  the caller specifies which paths
//! to test and which UIDs/GIDs to try. The shadow GID defaults (42, 15)
//! come from `AnalyzeArgs::effective_test_gids` and are not hardcoded into
//! the check logic.

use serde::{Deserialize, Serialize};

/// Name of the temporary file the squash probes create and remove.
///
/// Dot-prefixed so it is inconspicuous in a listing if cleanup fails.
const PROBE_NAME: &str = ".nfswolf_squash_probe";

/// Well-known anonuid values that indicate misconfiguration.
pub(crate) const ANON_UID_ROOT: u32 = 0;
pub(crate) const ANON_UID_NOBODY: u32 = 65534;

/// Security finding from analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Finding {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub description: String,
    pub evidence: String,
    pub remediation: String,
    pub export: Option<String>,
}

/// Finding severity levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

/// Complete analysis result for a host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct AnalysisResult {
    pub host: String,
    pub timestamp: String,
    pub os_guess: Option<String>,
    /// Server implementation fingerprint from null-filename LOOKUP probe.
    ///
    /// RFC 1813 sec. 3.2 requires `NFS3ERR_ACCES` for a zero-length filename,
    /// but Linux knfsd rejects it at the XDR layer with RPC `GARBAGE_ARGS`.
    /// The divergence is a cheap, unauthenticated implementation discriminator.
    pub impl_fingerprint: Option<String>,
    pub nfs_versions: Vec<String>,
    pub exports: Vec<ExportAnalysis>,
    pub findings: Vec<Finding>,
    /// Whether the write probes ran (`analyze --allow-write`). They are the
    /// only checks for F-1.2, F-4.1 and F-7.5, so a report without them must
    /// say so. `None` for dumps from versions that did not record it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_probes: Option<bool>,
    /// Checks that ran and reached no verdict. A finding that is absent from
    /// `findings` was either looked for and not found, or is listed here:
    /// without this list the two read the same. Empty in dumps from versions
    /// that did not record it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub untested: Vec<Untested>,
}

/// A check that could not reach a verdict, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Untested {
    /// The finding the check would have reported.
    pub id: String,
    /// The export it was looking at, when it was looking at one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export: Option<String>,
    /// What kept it from a verdict.
    pub reason: String,
}

impl Untested {
    fn new(id: &str, export: &str, reason: impl Into<String>) -> Self {
        Self { id: id.to_owned(), export: Some(export.to_owned()), reason: reason.into() }
    }

    /// A check of the host as a whole, with no export to name.
    fn host(id: &str, reason: impl Into<String>) -> Self {
        Self { id: id.to_owned(), export: None, reason: reason.into() }
    }
}

impl AnalysisResult {
    /// The checks that reached no verdict, for the reports: one line for
    /// each reason, naming the findings and the exports it applies to. The
    /// same reason usually stops several checks on several exports, and a
    /// line for each would bury the report's header.
    pub(crate) fn untested_lines(&self) -> Vec<String> {
        use std::collections::{BTreeMap, BTreeSet};
        /// Exports named in full on a line before the rest are counted.
        const NAMED: usize = 3;
        // A check of the host and a check of an export can stop for the same
        // reason. They are two lines: the first has no export to be "on".
        let mut by_reason: BTreeMap<(&str, bool), (BTreeSet<&str>, BTreeSet<&str>)> = BTreeMap::new();
        for u in &self.untested {
            let (ids, exports) = by_reason.entry((u.reason.as_str(), u.export.is_some())).or_default();
            let _ = ids.insert(u.id.as_str());
            if let Some(export) = &u.export {
                let _ = exports.insert(export.as_str());
            }
        }
        by_reason
            .into_iter()
            .map(|((reason, _), (ids, exports))| {
                let ids = ids.into_iter().collect::<Vec<_>>().join(", ");
                let named = exports.iter().take(NAMED).copied().collect::<Vec<_>>().join(", ");
                let place = match exports.len() {
                    0 => String::new(),
                    n if n <= NAMED => format!(" on {named}"),
                    n => format!(" on {named} and {} more", n - NAMED),
                };
                format!("{ids}{place}: {reason}")
            })
            .collect()
    }

    /// One-line statement of write-probe coverage for report headers, or
    /// `None` when the dump does not record it.
    #[must_use]
    pub(crate) const fn write_probes_summary(&self) -> Option<&'static str> {
        match self.write_probes {
            Some(true) => Some("run (test file created and removed as uid 0 and uid 99999)"),
            Some(false) => Some("not run -- F-1.2, F-4.1 and F-7.5 were not tested (rerun analyze with --allow-write)"),
            None => None,
        }
    }
}

/// `ExportAnalysis::hosts_known` for a JSON dump written before the field existed.
const fn hosts_known_default() -> bool {
    true
}

/// Analysis of a single export.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ExportAnalysis {
    pub path: String,
    pub allowed_hosts: Vec<String>,
    /// Whether `allowed_hosts` came from MOUNT EXPORT; false for exports found
    /// through the NFSv4 pseudo-FS. Older JSON dumps lack the field and were
    /// all MOUNT-based, hence the default.
    #[serde(default = "hosts_known_default")]
    pub hosts_known: bool,
    pub auth_methods: Vec<String>,
    pub writable: bool,
    pub no_root_squash: Option<bool>,
    pub escape_possible: bool,
    pub file_handle: String,
    /// Generic file access test results  --  replaces the old
    /// `shadow_readable: bool` with a test for any file/cred combo.
    pub file_access_tests: Vec<FileAccessTest>,
    /// NFSv4/4.1 ACL entries.
    pub nfs4_acls: Vec<Nfs4Ace>,
}

/// Result of testing whether a specific file is readable with specific credentials.
///
/// This is the generic replacement for the old hardcoded "`shadow_readable`" check.
/// The analyzer runs one test per (path, uid, gid) combination the user requested.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct FileAccessTest {
    /// Path that was tested (e.g., "/etc/shadow", "/etc/passwd")
    pub path: String,
    /// UID used for the test
    pub uid: u32,
    /// GID used for the test
    pub gid: u32,
    /// Whether the file was readable with these credentials
    pub readable: bool,
    /// First bytes of file content (truncated) as evidence, if readable
    pub preview: Option<String>,
    /// Whether escape was required to reach this path
    pub via_escape: bool,
}

/// Metadata harvested from an `NFS3ERR_ACCES` or `NFS3ERR_PERM` denial response.
///
/// Linux knfsd populates `post_op_attr` in error responses (fs/nfsd/nfs3xdr.c).
/// RFC 1813 sec. 3.1 "strongly encourages" servers to return as much attribute
/// data as possible on failure, so servers routinely disclose uid, gid, size,
/// mode, and timestamps for files the caller cannot access. This feeds the
/// credential ladder: knowing the file owner lets the attacker craft a targeted
/// AUTH_SYS credential instead of brute-forcing.
struct LeakedMetadata {
    /// Which NFS operation leaked the metadata (e.g. "LOOKUP", "READ").
    operation: &'static str,
    /// Path or component that triggered the denial.
    path: String,
    /// Owner UID from the leaked `post_op_attr`.
    uid: u32,
    /// Owner GID from the leaked `post_op_attr`.
    gid: u32,
    /// File size in bytes from the leaked `post_op_attr`.
    size: u64,
    /// POSIX permission mode bits from the leaked `post_op_attr`.
    mode: u32,
}

/// A single NFSv4 access control entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Nfs4Ace {
    pub ace_type: String,
    pub flags: u32,
    pub access_mask: u32,
    pub who: String,
}

/// Convert a wire-level `NfsAce4` into the display-oriented `Nfs4Ace`.
fn nfs4_ace_from_wire(ace: &nfs_v4::wire::NfsAce4) -> Nfs4Ace {
    let ace_type = match ace.ace_type {
        0 => "ALLOW".to_owned(),
        1 => "DENY".to_owned(),
        2 => "AUDIT".to_owned(),
        3 => "ALARM".to_owned(),
        other => format!("UNKNOWN({other})"),
    };
    Nfs4Ace { ace_type, flags: ace.flag, access_mask: ace.access_mask, who: ace.who.clone() }
}

/// Squash configuration detected via write-and-check probing.
///
/// Creates a test file and inspects the resulting ownership to infer
/// the effective squash settings (anonuid, `root_squash`, `all_squash`).
#[derive(Debug, Clone, Serialize)]
pub(crate) struct SquashProbeResult {
    /// UID of a file created with AUTH_SYS uid=99999 (arbitrary non-root).
    /// If the file is owned by 99999: `no_all_squash` (attacker controls identity).
    /// If owned by 65534 (nobody): `all_squash` with default anonuid.
    /// If owned by 0: `all_squash` with anonuid=0 (critical misconfig).
    /// If owned by another UID: `all_squash` with custom anonuid.
    pub observed_uid: u32,
    pub observed_gid: u32,
    /// Whether UID 0 writes are accepted (`no_root_squash`).
    pub root_squash_bypassed: bool,
    /// Inferred squash mode.
    pub squash_mode: String,
    /// Whether the `insecure` option appears active (accepts ports >1024).
    pub insecure_port: bool,
}

// --- AnalyzeConfig ---

use std::net::SocketAddr;
use std::sync::Arc;

use nfs_v3::wire::{LOOKUP3args, Nfs3Option, Nfs3Result, PATHCONF3args, READ3args, cookieverf3, diropargs3, filename3, nfsstat3, sattr3};
use nfs_v3::{Nfs3Error, Nfs3Fault};
use onc_rpc_client::RpcError;
use onc_xdr::Opaque;

use crate::engine::escape::{EscapeConfig, EscapeProbe, EscapeRootOutcome, Nfs3EscapeProbe, ProbeRefusal, find_escape_root};
use crate::engine::file_handle::{FileHandleAnalyzer, FsType, OsGuess, SigningStatus, WindowsHandleVersion};
use crate::proto::auth::{AuthSys, Credential};
use crate::proto::circuit::CircuitBreaker;
use crate::proto::conn::{ConnectOpts, ReconnectStrategy, parse_proxy_addr, socks5_connect};
use crate::proto::mount::{ExportEntry, NfsMountClient};
use crate::proto::nfs3::types::FileHandle;
use crate::proto::nfs3::{Nfs3Client, PooledNfs3 as _};
use crate::proto::pool::{ConnectionPool, PoolKey};
use crate::proto::portmap::PortmapClient;
use crate::proto::transport::PooledTransport;
use crate::util::stealth::StealthConfig;

/// Configuration for a full analysis run against one host.
///
/// Every read-only check the analyzer knows about runs unconditionally; the
/// write probes run only with `Analyzer::with_allow_write`. The per-run knobs
/// are which paths/UIDs/GIDs to use for the file-access probes.
#[derive(Debug)]
pub(crate) struct AnalyzeConfig {
    /// Target hostname or IP address.
    pub host: String,
    /// NFS port (default 2049).
    pub port: u16,
    /// Paths to test for readability (e.g., "/etc/shadow").
    pub test_paths: Vec<String>,
    /// UIDs to use when testing file readability.
    pub test_uids: Vec<u32>,
    /// GIDs to use when testing file readability.
    pub test_gids: Vec<u32>,
}

// --- Analyzer ---

/// Orchestrates all security checks against a single NFS server.
///
/// Holds pool-backed protocol clients and dispatches to per-check helper functions.
/// Each check is a free function to keep `analyze()` short.
pub(crate) struct Analyzer {
    /// Pool-backed NFSv3 client.
    pub nfs3: Arc<Nfs3Client>,
    /// MOUNT protocol client for export enumeration and handle acquisition.
    pub mount: NfsMountClient,
    /// Portmapper client for service enumeration and amplification checks.
    pub portmap: PortmapClient,
    /// Stealth pacing applied to per-export probe RPCs (Critical Design Rule 10).
    pub stealth: StealthConfig,
    /// Shared connection pool for per-export clients (avoids a fresh pool per export).
    pub pool: Arc<ConnectionPool>,
    /// Shared circuit breaker for per-export clients.
    pub circuit: Arc<CircuitBreaker>,
    /// AUTH_SYS machinename from --hostname (F-1.4).
    pub hostname: String,
    /// Auxiliary GIDs from --aux-gids, threaded into per-export credentials.
    pub aux_gids: Vec<u32>,
    /// Network options from the global flags: SOCKS5 proxy, NFS/mountd/
    /// portmapper ports, `--skip-rpc`, `--privileged-port`.
    pub net: ConnectOpts,
    /// Skip MOUNT entirely (`--skip-mountd`): exports come from the NFSv4
    /// pseudo-filesystem and every export takes the NFSv4 path.
    pub skip_mountd: bool,
    /// Probe timeout override (`--timeout`); `None` keeps [`PROBE_TIMEOUT`].
    pub timeout: Option<std::time::Duration>,
    /// Run the write probes (`--allow-write`, design rule 8). They create and
    /// remove a test file in each writable export.
    pub allow_write: bool,
}

/// Default timeout for one analyzer probe (a connect, a COMPOUND, a sideband call).
const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

impl std::fmt::Debug for Analyzer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Analyzer").finish_non_exhaustive()
    }
}

impl Analyzer {
    /// Construct an Analyzer from pre-built clients.
    #[must_use]
    pub(crate) fn new(nfs3: Arc<Nfs3Client>, mount: NfsMountClient, portmap: PortmapClient, pool: Arc<ConnectionPool>, circuit: Arc<CircuitBreaker>, hostname: String, aux_gids: Vec<u32>) -> Self {
        Self { nfs3, mount, portmap, stealth: StealthConfig::none(), pool, circuit, hostname, aux_gids, net: ConnectOpts::default(), skip_mountd: false, timeout: None, allow_write: false }
    }

    /// Use the global network options (proxy, ports, `--skip-rpc`) for every
    /// probe the analyzer opens itself.
    #[must_use]
    pub(crate) fn with_net(mut self, net: ConnectOpts) -> Self {
        self.net = net;
        self
    }

    /// Skip MOUNT entirely (`--skip-mountd`).
    #[must_use]
    pub(crate) const fn with_skip_mountd(mut self, skip_mountd: bool) -> Self {
        self.skip_mountd = skip_mountd;
        self
    }

    /// Override the per-probe timeout (`--timeout`).
    #[must_use]
    pub(crate) const fn with_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.timeout = timeout;
        self
    }

    /// Allow the write probes (`--allow-write`).
    #[must_use]
    pub(crate) const fn with_allow_write(mut self, allow_write: bool) -> Self {
        self.allow_write = allow_write;
        self
    }

    /// Timeout for one probe: `--timeout` when given, else [`PROBE_TIMEOUT`].
    fn probe_timeout(&self) -> std::time::Duration {
        self.timeout.unwrap_or(PROBE_TIMEOUT)
    }

    /// Apply the configured stealth delay/jitter to per-export probe RPCs.
    ///
    /// Without this the per-export client is built with `StealthConfig::none()`,
    /// so a `--delay`/`--jitter` run would still emit a full-rate burst of mount,
    /// READDIRPLUS, and write probes (Critical Design Rule 10).
    #[must_use]
    pub(crate) fn with_stealth(mut self, stealth: StealthConfig) -> Self {
        self.stealth = stealth;
        self
    }

    /// Run all enabled security checks and return a consolidated result.
    ///
    /// Enumerates exports via MOUNT, acquires root handles, and dispatches
    /// per-export and global checks. Returns findings even on partial failure.
    pub(crate) async fn analyze(&self, config: &AnalyzeConfig) -> anyhow::Result<AnalysisResult> {
        let addr: SocketAddr = format!("{}:{}", config.host, config.port).parse()?;
        let nfs_port = self.net.nfs_port.unwrap_or(2049);
        let timestamp = chrono_now();
        let mut findings: Vec<Finding> = Vec::new();
        let mut untested: Vec<Untested> = Vec::new();

        // Enumerate portmapper first  --  gives us NFS versions + global services.
        // With --skip-rpc the versions come from an RPC NULL per version on the
        // NFS port instead, and the portmapper-only checks (NIS, amplification)
        // are skipped.
        let (nfs_versions, portmapper_seen) = self.served_versions(addr, nfs_port, &mut untested).await;
        let version_strings: Vec<String> = nfs_versions.iter().map(|v| format!("NFSv{v}")).collect();
        // The version list is the line between a check that does not apply to
        // this server and one that applies and got no answer.
        let v4_served = nfs_versions.contains(&4);

        // Global checks that don't need a mounted export.
        check_v2_downgrade(&nfs_versions, &mut findings);
        if !self.net.skip_rpc {
            run_nis_check(&self.portmap, addr, portmapper_seen, &mut findings, &mut untested).await;
            run_amplification_check(&self.portmap, addr, portmapper_seen, &mut findings, &mut untested).await;
        }
        check_webnfs_public_handle(addr, nfs_port, &nfs_versions, &mut findings, &mut untested, self.net.proxy.as_deref(), &self.hostname, &self.stealth, self.probe_timeout()).await;
        check_auth_tls(addr, nfs_port, !nfs_versions.is_empty(), &mut findings, &mut untested, self.net.proxy.as_deref(), &self.stealth, self.probe_timeout()).await;

        // EXCHANGE_ID fingerprint: most authoritative source of server identity.
        // Runs before per-export checks because it needs no MOUNT and works even
        // when all exports deny access. Overrides the null-filename behavioral
        // probe when the server supports NFSv4.1.
        let exchange_id_fp = probe_exchange_id(addr, nfs_port, self.net.proxy.as_deref(), &self.stealth, self.probe_timeout()).await;

        // NFSv4.1 pNFS topology probe: EXCHANGE_ID + conditional GETDEVICELIST.
        probe_pnfs_topology(addr, nfs_port, v4_served, &mut findings, &mut untested, self.net.proxy.as_deref(), &self.stealth, self.probe_timeout()).await;

        let exports = self.find_exports(addr, nfs_port, &nfs_versions, &mut untested).await;
        check_export_acls(&exports, &mut findings, &mut untested);
        // Whether anything on this host spoke NFS: without that, the checks
        // of the host below have nothing they could apply to.
        let nfs_seen = !nfs_versions.is_empty() || !exports.is_empty();

        let mut export_analyses: Vec<ExportAnalysis> = Vec::new();
        // Start with the EXCHANGE_ID result; fall back to null-filename probe
        // if the server doesn't support v4.1.
        let mut impl_fingerprint: Option<String> = exchange_id_fp;
        // The null-filename probe is also what identifies Linux knfsd for
        // F-5.9, so it runs even when EXCHANGE_ID already named the server:
        // Linux knfsd returns no impl_id, and its EXCHANGE_ID fingerprint never
        // says "Linux knfsd".
        let mut null_filename_fp: Option<String> = None;
        for entry in &exports {
            let ea = self.analyze_export(config, addr, entry, &nfs_versions, portmapper_seen, &mut findings, &mut untested).await;
            // Run the null-filename fingerprint probe once, on the first
            // export that mounted successfully (non-empty handle).
            if null_filename_fp.is_none()
                && !ea.file_handle.is_empty()
                && let Ok(fh) = FileHandle::from_hex(&ea.file_handle)
            {
                let probe_client = self.build_export_client(addr, entry);
                null_filename_fp = Some(check_null_filename_fingerprint(&probe_client, &fh).await);
            }
            export_analyses.push(ea);
        }
        if impl_fingerprint.is_none() {
            impl_fingerprint.clone_from(&null_filename_fp);
        }

        // F-3.1 (Plaintext Wire Protocol): host-level transport-confidentiality
        // check, backed by the auth flavors collected per export above.
        check_plaintext_transport(&export_analyses, nfs_seen, &mut findings, &mut untested);

        // Linux knfsd execute-implies-read: nfsd_permission() unconditionally adds
        // NFSD_MAY_OWNER_OVERRIDE to every file-open check, which falls back to
        // MAY_EXEC when READ is denied on a regular file (C702 sec. 12.3.3). Files
        // with mode 0111 (execute-only) are therefore readable via NFS by anyone
        // with execute permission. Emit once per host when Linux knfsd is detected.
        check_execute_implies_read(null_filename_fp.as_deref(), nfs_seen, &mut findings, &mut untested);

        // OS guess from first valid handle.
        let os_guess = export_analyses.iter().find_map(|ea| if ea.file_handle.is_empty() { None } else { FileHandle::from_hex(&ea.file_handle).ok() });
        let os_string = os_guess.map(|fh| check_os_fingerprint(&fh, &nfs_versions));

        Ok(AnalysisResult { host: config.host.clone(), timestamp, os_guess: os_string, impl_fingerprint, nfs_versions: version_strings, exports: export_analyses, findings, write_probes: Some(self.allow_write), untested })
    }

    /// The NFS versions the server offers, and whether the portmapper answered.
    ///
    /// When the portmapper's list cannot be read, only NFSv4 is asked for
    /// directly, so NFSv2 and NFSv3 are never looked for: the checks that go
    /// by the list ([`VERSION_LIST_CHECKS`]) are recorded as not tested.
    async fn served_versions(&self, addr: SocketAddr, nfs_port: u16, untested: &mut Vec<Untested>) -> (Vec<u32>, bool) {
        if self.net.skip_rpc {
            return (probe_nfs_versions_direct(addr, nfs_port, self.net.proxy.as_deref(), &self.stealth, self.probe_timeout()).await, false);
        }
        let (mut versions, portmapper_seen) = match self.portmap.detect_nfs_versions(addr).await {
            Ok(versions) => (versions, true),
            Err(e) => {
                not_tested(untested, &VERSION_LIST_CHECKS, None, &format!("NFSv2 and NFSv3 were not looked for: {PORTMAPPER_LIST_UNREAD}: {}", causes(&e)));
                (Vec::new(), false)
            },
        };
        // When the portmapper is unreachable (e.g. EFS: port 111 closed) but
        // port 2049 is open, the version list may be empty.  Probe NFSv4
        // directly so the later flat-namespace check and v4 fallback work.
        if versions.is_empty() && crate::cli::shell::verify_nfs_version_tcp(addr.ip(), nfs_port, 4, self.probe_timeout(), self.net.proxy.as_deref()).await {
            versions.push(4);
        }
        (versions, portmapper_seen)
    }

    /// The export list from MOUNT EXPORT: version 3 first, version 1 when
    /// that gives nothing (e.g., mountd -N 3). `Err` is why neither answered.
    async fn mount_exports(&self, addr: SocketAddr) -> Result<Vec<ExportEntry>, String> {
        let v3_error = match self.mount.list_exports(addr).await {
            Ok(exports) if !exports.is_empty() => return Ok(exports),
            Ok(_) => None,
            Err(e) => Some(causes(&e)),
        };
        match (self.mount.list_exports_v1(addr).await, v3_error) {
            (Ok(exports), _) => Ok(exports),
            // Version 3 answered with an empty list, and version 1 failing
            // after that takes nothing from the answer.
            (Err(_), None) => Ok(Vec::new()),
            (Err(_), Some(v3_error)) => Err(v3_error),
        }
    }

    /// The exports to analyze: from MOUNT, else from the NFSv4 namespace.
    ///
    /// When there are none because a list that should have been there could
    /// not be read, that is recorded: no per-export check ran.
    async fn find_exports(&self, addr: SocketAddr, nfs_port: u16, nfs_versions: &[u32], untested: &mut Vec<Untested>) -> Vec<ExportEntry> {
        // Per-export checks. Try MOUNT v3 EXPORT first; fall back to MOUNT v1
        // EXPORT when v3 is unavailable (e.g., mountd -N 3).
        // --skip-mountd goes straight to the NFSv4 pseudo-filesystem walk.
        // How asking MOUNT went: not asked, answered, or why it did not answer.
        let (mut exports, mount) = if self.skip_mountd {
            (Vec::new(), None)
        } else {
            match self.mount_exports(addr).await {
                Ok(exports) => (exports, Some(Ok(()))),
                Err(why) => (Vec::new(), Some(Err(why))),
            }
        };
        // NFSv4-only servers have no MOUNT protocol. Discover exports by
        // walking the pseudo-filesystem and detecting fsid boundaries.
        let mut walk_error = None;
        if exports.is_empty() {
            match discover_v4_exports(addr, nfs_port, self.net.proxy.as_deref(), &self.hostname, &self.stealth, self.probe_timeout()).await {
                Ok(found) => exports = found,
                Err(why) => walk_error = Some(why),
            }
        }
        // Flat-namespace servers (Amazon EFS, some appliances): the pseudo-root
        // IS the real filesystem — no fsid boundaries, no child exports.  When
        // the walk returns nothing but the server answers NFSv4, synthesize a
        // single "/" export so the per-export checks have something to test.
        if exports.is_empty() && nfs_versions.contains(&4) {
            match probe_v4_flat_namespace(addr, nfs_port, self.net.proxy.as_deref(), &self.hostname, &self.stealth, self.probe_timeout()).await {
                Ok(Some(root_export)) => {
                    tracing::info!("NFSv4 flat namespace detected -- treating root as a single export");
                    exports.push(root_export);
                },
                Ok(None) => {},
                Err(why) => walk_error = walk_error.or(Some(why)),
            }
        }
        if exports.is_empty()
            && let Some(why) = export_list_gap(nfs_versions, mount, walk_error)
        {
            not_tested(untested, &EXPORT_LIST_CHECKS, None, &why);
        }
        exports
    }

    /// Record what an export that gave no NFSv3 handle was not tested for;
    /// see [`lost_without_v3_handle`] for the arguments.
    fn no_v3_handle(&self, config: &AnalyzeConfig, export: &str, v3_protocol: bool, v4_served: bool, mount_gave_handle: bool, untested: &mut Vec<Untested>) {
        let read_probes = !config.test_paths.is_empty() && !config.test_uids.is_empty() && !config.test_gids.is_empty();
        let ids = lost_without_v3_handle(read_probes, self.allow_write, v3_protocol, v4_served, !self.net.skip_rpc, mount_gave_handle);
        not_tested(untested, &ids, Some(export), NO_V3_HANDLE);
    }

    /// Build a pool-backed NFSv3 client for the given export.
    ///
    /// Shares pool / circuit / proxy / hostname / aux-gids with the analyzer
    /// so every per-export probe uses the same connection infrastructure.
    fn build_export_client(&self, addr: SocketAddr, entry: &ExportEntry) -> Arc<Nfs3Client> {
        let uid = self.nfs3.uid();
        let gid = self.nfs3.gid();
        let gids = crate::cli::probe::build_gid_list(gid, &self.aux_gids);
        let cred = Credential::Sys(AuthSys::with_groups(uid, gid, &gids, &self.hostname));
        let key = PoolKey { host: addr, export: entry.path.clone(), uid, gid };
        Arc::new(Nfs3Client::new(PooledTransport::new(Arc::clone(&self.pool), key, Arc::clone(&self.circuit), self.stealth.clone(), cred, ReconnectStrategy::Persistent)))
    }

    /// Analyze a single export: mount it, run per-export checks, return the result.
    #[expect(clippy::cognitive_complexity, reason = "per-export check sequence is inherently sequential; splitting would scatter the analysis flow")]
    async fn analyze_export(&self, config: &AnalyzeConfig, addr: SocketAddr, entry: &ExportEntry, nfs_versions: &[u32], portmapper_seen: bool, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>) -> ExportAnalysis {
        let v3_served = nfs_versions.contains(&3);
        let v4_served = nfs_versions.contains(&4);
        let mut ea = ExportAnalysis {
            path: entry.path.clone(),
            allowed_hosts: entry.allowed_hosts.clone(),
            hosts_known: entry.hosts_known,
            auth_methods: Vec::new(),
            writable: false,
            no_root_squash: None,
            escape_possible: false,
            file_handle: String::new(),
            file_access_tests: Vec::new(),
            nfs4_acls: Vec::new(),
        };

        // --skip-mountd: no MNT, so no NFSv3 handle; take the NFSv4 path that
        // NFSv3-less servers already use.
        if self.skip_mountd {
            // MOUNT was turned off, and with it the findings about MOUNT and
            // the NFSv3 it leads to; what is left is what the export itself
            // was not tested for.
            self.no_v3_handle(config, &entry.path, false, v4_served, false, untested);
            self.analyze_export_v4_fallback(config, addr, entry, v4_served, findings, untested, &mut ea).await;
            return ea;
        }

        // Handle acquisition matrix: try MOUNT v3 and v1, derive all length
        // variants (raw, trimmed, padded to 32/64), test each against NFSv3 + NFSv2
        // GETATTR. This catches F-1.6 (v1 leaks handle when v3 requires krb5) and
        // cross-version handle reuse (v1 handle works with v3 ops).
        let export_nfs3 = self.build_export_client(addr, entry);
        let probe = crate::cli::probe::acquire_and_test_handles(&self.mount, &export_nfs3, addr, &entry.path, &self.stealth, &self.net, &self.hostname).await;

        if probe.v1_bypass {
            findings.push(make_finding(
                &FindingSpec {
                    id: "F-1.6",
                    title: "MOUNT v1 leaks handle when MOUNT v3 denies access (auth bypass)",
                    desc: &format!(
                        "MOUNT v3 for export {} failed but MOUNT v1 succeeded. The v1 handle \
                         is usable with NFSv3 operations because the NFS daemon validates handle \
                         bytes, not the MOUNT version (RFC 2623 S2.6).",
                        entry.path
                    ),
                    evidence: &format!("v3_error={}, v1_handle_variants_tested={}", probe.v3_error.as_deref().unwrap_or("unknown"), probe.tested.len()),
                    remediation: "Disable MOUNT v1 (mountd -N 1) or disable NFSv2 entirely (nfs.conf: vers2=n).",
                    export: Some(&entry.path),
                },
                Severity::Critical,
            ));
        }

        let Some(best) = probe.best_v3() else {
            // NFSv3 MOUNT failed -- try NFSv4 LOOKUP to get a handle for
            // read-only checks (escape, handle analysis, NFS_ACL, SECINFO).
            // Write tests (squash probes) require v3 and are skipped.
            tracing::debug!(export = %entry.path, "No v3 handle; trying NFSv4 LOOKUP fallback");
            ea.auth_methods = probe.auth_flavors.iter().map(|&f| crate::proto::auth::flavor_name(f)).collect();
            let before = untested.len();
            self.no_v3_handle(config, &entry.path, v3_served, v4_served, !probe.tested.is_empty(), untested);
            // The one thing a handle that passed no test can still have
            // shown: the server turned the credential's flavor down.
            if probe.too_weak {
                findings.push(auth_tooweak_finding(&entry.path));
                forget(untested, before, &["F-1.8"]);
            }
            self.analyze_export_v4_fallback(config, addr, entry, v4_served, findings, untested, &mut ea).await;
            return ea;
        };

        let fh = best.variant.handle.clone();
        tracing::debug!(export = %entry.path, variant = %best.variant.label, "Using handle variant for analysis");
        ea.file_handle = fh.to_hex();
        ea.auth_methods = probe.auth_flavors.iter().map(|&f| crate::proto::auth::flavor_name(f)).collect();

        let nfs_port = self.net.nfs_port.unwrap_or(2049);
        check_auth_methods(&entry.path, &probe.auth_flavors, findings);
        // NFSv4 probes: SECINFO, per-path SECINFO, SEC_LABEL, xattrs, LOOKUPP, cross-export.
        let before_nfs4 = untested.len();
        run_nfs4_export_checks(addr, nfs_port, &entry.path, v4_served, findings, untested, self.net.proxy.as_deref(), &self.hostname, &self.stealth, self.probe_timeout()).await;
        // MOUNT's flavor list has given F-1.7, F-3.7 and F-3.9 their verdict
        // just above; SECINFO not answering takes nothing from it.
        if !probe.auth_flavors.is_empty() {
            forget(untested, before_nfs4, &MOUNT_FLAVOR_CHECKS);
        }
        run_handle_checks(addr, nfs_port, &fh, &entry.path, findings, untested, self.net.proxy.as_deref(), &self.hostname, &self.stealth, self.probe_timeout()).await;

        // PATHCONF: case-insensitive detection (Windows/NTFS fingerprint) and
        // unrestricted chown detection (ownership hijacking).
        check_pathconf(&export_nfs3, &fh, &entry.path, findings, untested).await;

        // FSINFO: time_delta (non-Linux fingerprint) and properties bitmask.
        check_fsinfo_properties(&export_nfs3, &fh, &entry.path, findings, untested).await;

        // FSSTAT: disk capacity and inode pressure.
        check_fsstat_capacity(&export_nfs3, &fh, &entry.path, findings, untested).await;

        // Silly-rename detection: .nfs<hex> files indicate open-unlinked files.
        check_silly_renames(&export_nfs3, &fh, &entry.path, findings, untested).await;

        // Write verifier stability (reboot oracle): zero-count COMMIT returns
        // the server's writeverf3 at no I/O cost. Two matching probes confirm
        // the server has been up continuously; a mismatch means a reboot (or
        // volatile-cache discard) occurred between probes.
        check_write_verifier(&export_nfs3, &fh, &entry.path, findings, untested).await;

        // AUTH_NONE metadata leak: check if the server allows unauthenticated
        // GETATTR on the export root handle (RFC 2623 S2.3.2 automounter support).
        check_auth_none_leak(addr, nfs_port, &fh, &entry.path, findings, untested, self.net.proxy.as_deref(), &self.stealth, self.probe_timeout()).await;

        // AUTH_TOOWEAK oracle: probe whether the server enforces stronger auth than
        // AUTH_SYS at the NFS operation level (even though MOUNT accepted AUTH_SYS).
        check_auth_tooweak(&export_nfs3, &fh, &entry.path, findings, untested).await;

        // RQUOTA UID enumeration (F-5.15).
        check_rquota((!self.net.skip_rpc).then_some(&self.portmap), portmapper_seen, addr, &entry.path, findings, untested, self.net.proxy.as_deref(), &self.hostname, &self.stealth, self.probe_timeout()).await;

        // Export escape check (F-2.x). Capture the confirmed escape handle so the
        // --test-read probes below can walk from the filesystem root.
        let escape_fh = check_escape(&export_nfs3, &fh, &entry.path, findings, untested).await;
        ea.escape_possible = escape_fh.is_some();

        // BTRFS subvolume escape (F-2.4)  --  if handle fingerprints as BTRFS.
        check_btrfs_escape(&export_nfs3, &fh, &entry.path, findings, untested).await;

        // Bind mount escape (F-2.6): not separately detectable. A bind mount
        // export is indistinguishable from a regular subtree export on the NFS
        // wire: same fsid, same handles, same READDIRPLUS/FSSTAT results. The
        // mount namespace is a kernel-side abstraction invisible to NFS clients.
        // F-2.1 already covers the escape vector -- if subtree_check is off and
        // the filesystem-root handle resolves, the attacker reaches the entire
        // filesystem regardless of whether the export is a bind mount. The old
        // heuristic (comparing in-handle fsid bytes against fattr3.fsid) was
        // unsound because those use different encodings. No client-side oracle
        // can distinguish "bind mount of /data/project-a" from "direct export
        // of /data/project-a" without server-side information.

        // The checks that judge an export by what is in its root share one
        // listing of it: nohide/crossmnt detection (F-7.3) and the symlink
        // attack preconditions (F-4.4, any world-writable directory).
        if let Some(root) = list_export_root(&export_nfs3, &fh, &entry.path, untested).await {
            check_nohide(root.fsid, &root.entries, &entry.path, findings);
            check_symlink_preconditions(&root.entries, &entry.path, findings);
        }

        // Squash probes create a file, then remove it, so they run only with
        // --allow-write (design rule 8). Run the non-root (uid=99999) probe
        // first: its observed UID is the discriminator that tells genuine
        // no_root_squash (F-4.1) apart from all_squash+anonuid=0 (F-7.5), both
        // of which land a uid=0 write as root.
        if self.allow_write {
            let squash_anon_uid = check_squash_config(&export_nfs3, &fh, &entry.path, findings, untested).await;
            check_no_root_squash(&export_nfs3, &fh, &entry.path, squash_anon_uid, findings, untested).await;
        }

        // `insecure` export option (F-7.2): probe by issuing MNT from an unprivileged
        // source port (>= 1024). If the server accepts, the `insecure` option is active.
        check_insecure_port(&self.mount, addr, &entry.path, findings, untested, self.net.proxy.as_deref()).await;

        // Missing nosuid/nodev (F-7.4): intentionally NOT emitted. nosuid/nodev are
        // CLIENT-side mount options enforced by the mounting kernel, not server
        // export flags -- the MNTPROC_EXPORT response carries only the export path
        // and its host group list (see ExportEntry), so the server never exposes
        // whether a client mounts with nosuid/nodev. No collected data backs an
        // F-7.4 detection here, so analyze does not claim one.

        // File access tests from --test-read paths (F-1.3: auxiliary group injection).
        // Walk from the confirmed escape (filesystem-root) handle when one was found
        // -- that is the "after export escape" read --test-read documents (shadow is
        // typically only reachable post-escape). Fall back to the export root otherwise.
        let (probe_root, via_escape): (&FileHandle, bool) = match escape_fh.as_ref() {
            Some(root) => (root, true),
            None => (&fh, false),
        };
        let mut all_metadata_leaks: Vec<LeakedMetadata> = Vec::new();
        // Paths with read probes that got no answer: whether another
        // credential read the path all the same, and the reason to record.
        let mut read_gaps: Vec<(bool, String)> = Vec::new();
        for path in &config.test_paths {
            // Aggregate every credential that read this path into ONE F-1.3 finding
            // rather than emitting a near-identical finding per GID -- the default
            // gids=[0,42,15] previously produced three duplicates for one readable
            // file. The dedup unit is (export, path).
            let mut readable_creds: Vec<String> = Vec::new();
            let mut first_preview: Option<String> = None;
            let mut unanswered: Vec<String> = Vec::new();
            for &uid in &config.test_uids {
                for &gid in &config.test_gids {
                    let (test, leaks, gap) = probe_file_access(&export_nfs3, probe_root, path, uid, gid, via_escape).await;
                    if test.readable {
                        readable_creds.push(format!("uid={uid} gid={gid}"));
                        if first_preview.is_none() {
                            first_preview.clone_from(&test.preview);
                        }
                    }
                    ea.file_access_tests.push(test);
                    all_metadata_leaks.extend(leaks);
                    unanswered.extend(gap);
                }
            }
            if let Some(first) = unanswered.first() {
                read_gaps.push((!readable_creds.is_empty(), format!("read probes of {path} went unanswered ({}), the first: {first}", unanswered.len())));
            }
            if !readable_creds.is_empty() {
                findings.push(make_finding(
                    &FindingSpec {
                        // F-1.3: file readable via crafted UID/GID credential
                        // (most commonly shadow GID injection, RFC 2623 S2.2.1).
                        id: "F-1.3",
                        title: "Sensitive file readable via UID/GID credential",
                        desc: &format!(
                            "File {path} readable with spoofed AUTH_SYS credentials ({}). \
                             AUTH_SYS credential spoofing (RFC 2623 S2.2.1) allows any client \
                             to claim any UID/GID.",
                            readable_creds.join(", ")
                        ),
                        evidence: first_preview.as_deref().unwrap_or("(no preview)"),
                        remediation: "Use sec=krb5p to authenticate credentials. \
                                      Set root_squash and restrict shadow GID membership.",
                        export: Some(&entry.path),
                    },
                    Severity::Critical,
                ));
            }
        }

        // F-5.6: Metadata disclosed on access denial (RFC 1813 sec. 3.1).
        // Deduplicate by (operation, path) so repeated credential probes against
        // the same component do not inflate the evidence list.
        if !all_metadata_leaks.is_empty() {
            all_metadata_leaks.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.operation.cmp(b.operation)));
            all_metadata_leaks.dedup_by(|a, b| a.path == b.path && a.operation == b.operation);
            let evidence_lines: Vec<String> = all_metadata_leaks.iter().map(|l| format!("{} on {}: uid={}, gid={}, size={}, mode={:#o}", l.operation, l.path, l.uid, l.gid, l.size, l.mode)).collect();
            findings.push(make_finding(
                &FindingSpec {
                    id: "F-5.6",
                    title: "Metadata disclosed on access denial",
                    desc: "The server returned file attributes (uid, gid, size, mode) in \
                           the post_op_attr of NFS3ERR_ACCES/NFS3ERR_PERM denial responses. \
                           RFC 1813 sec. 3.1 encourages returning attribute data on failure; \
                           Linux knfsd always does (fs/nfsd/nfs3xdr.c). This discloses \
                           ownership and size of files the caller cannot read, enabling \
                           targeted credential selection for the UID/GID that owns the file.",
                    evidence: &evidence_lines.join("; "),
                    remediation: "No server-side mitigation exists short of patching nfsd to \
                                  suppress post_op_attr on permission denials. Use sec=krb5p \
                                  to prevent unauthenticated callers from reaching the denial path.",
                    export: Some(&entry.path),
                },
                Severity::Low,
            ));
        }

        // A read probe that got no answer could have read the file, or been
        // refused with the attributes F-5.6 is about. Neither is left open
        // where another probe has already shown it.
        for (read, why) in read_gaps {
            let mut lost: Vec<&str> = Vec::new();
            if !read {
                lost.push("F-1.3");
            }
            if all_metadata_leaks.is_empty() {
                lost.push("F-5.6");
            }
            not_tested(untested, &lost, Some(&entry.path), &why);
        }

        ea
    }

    /// Fallback analysis path when NFSv3 MOUNT fails but NFSv4 may work.
    ///
    /// Navigates into the export via NFSv4 PUTROOTFH + LOOKUP chain, then
    /// runs the checks that work with raw file handles (escape, handle
    /// analysis, `NFS_ACL`, SECINFO). Write tests (squash probes) are skipped
    /// because they require NFSv3 create/unlink.
    ///
    /// An export that gives no handle here either has had none of the checks
    /// that read one, and none of the NFSv4 checks: both are recorded.
    async fn analyze_export_v4_fallback(&self, _config: &AnalyzeConfig, addr: SocketAddr, entry: &ExportEntry, v4_served: bool, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>, ea: &mut ExportAnalysis) {
        use crate::proto::nfs4::compound::Nfs4DirectClient;
        use crate::proto::nfs4::types::{ArgOp, ResOpData};

        let nfs_port = self.net.nfs_port.unwrap_or(2049);
        let nfs_addr = SocketAddr::new(addr.ip(), nfs_port);
        let mut client = match Nfs4DirectClient::connect_with_auth_proxy(nfs_addr, 0, 0, &self.hostname, self.net.proxy.as_deref()).await {
            Ok(client) => client.with_stealth(self.stealth.clone()),
            Err(e) => {
                tracing::debug!(export = %entry.path, "NFSv4 fallback: connect failed");
                no_file_handle(untested, &entry.path, v4_served, &format!("{NFS4_CONNECTION} failed: {}", causes(&e)));
                return;
            },
        };

        let components: Vec<&str> = entry.path.trim_start_matches('/').split('/').filter(|c| !c.is_empty()).collect();
        let v4_fh_bytes = match nfs4_export_fh(&mut client, &components).await {
            Ok(fh) => fh,
            Err(why) => {
                tracing::debug!(export = %entry.path, "NFSv4 fallback: LOOKUP failed");
                no_file_handle(untested, &entry.path, v4_served, &why);
                return;
            },
        };

        let fh = FileHandle::from_bytes(&v4_fh_bytes);
        ea.file_handle = fh.to_hex();
        tracing::info!(export = %entry.path, fh_len = v4_fh_bytes.len(), "NFSv4 fallback: acquired handle via LOOKUP");

        // The subvolume probes (F-2.4) are READDIRPLUS calls, sent over
        // NFSv3 only.
        if FileHandleAnalyzer::fingerprint_fs(&fh) == FsType::Btrfs {
            untested.push(Untested::new("F-2.4", &entry.path, NO_V3_HANDLE));
        }

        // Attempt to fetch NFSv4 ACLs (FATTR4_ACL, attr 12) for the export root.
        {
            use crate::proto::nfs4::types::AttrRequest;
            let acl_ops = vec![ArgOp::Putfh(v4_fh_bytes.clone()), ArgOp::Getattr(AttrRequest::acl_only())];
            if let Ok(acl_res) = client.compound(acl_ops).await
                && acl_res.status == 0
            {
                for op in &acl_res.results {
                    if let ResOpData::Getattr(decoded) = &op.data
                        && let Some(ref wire_acl) = decoded.acl
                    {
                        ea.nfs4_acls = wire_acl.iter().map(nfs4_ace_from_wire).collect();
                        tracing::info!(export = %entry.path, ace_count = ea.nfs4_acls.len(), "NFSv4 ACL decoded");
                    }
                }
            }
        }

        // Checks that work with raw handles (no v3 client needed).
        run_handle_checks(addr, nfs_port, &fh, &entry.path, findings, untested, self.net.proxy.as_deref(), &self.hostname, &self.stealth, self.probe_timeout()).await;

        // NFSv4-specific checks (SECINFO, LOOKUPP, cross-export).
        run_nfs4_export_checks(addr, nfs_port, &entry.path, v4_served, findings, untested, self.net.proxy.as_deref(), &self.hostname, &self.stealth, self.probe_timeout()).await;

        // Escape check via the unified engine (works with any handle format).
        let escape_fh = check_escape_v4_handle(&fh, &entry.path, findings, untested, nfs_addr, self.net.proxy.as_deref(), &self.hostname, &self.stealth).await;
        ea.escape_possible = escape_fh.is_some();
    }
}

/// `EscapeProbe` wrapping an `Nfs4DirectClient` behind a tokio Mutex.
struct AnalyzerV4EscapeProbe {
    client: tokio::sync::Mutex<crate::proto::nfs4::compound::Nfs4DirectClient>,
}

impl EscapeProbe for AnalyzerV4EscapeProbe {
    async fn probe_getattr(&self, handle: &[u8]) -> Result<(bool, u64), ProbeRefusal> {
        use crate::proto::nfs4::types::{ArgOp, AttrRequest, ResOpData};
        let mut client = self.client.lock().await;
        let ops = vec![ArgOp::Putfh(handle.to_vec()), ArgOp::Getattr(AttrRequest::shell_attrs())];
        // A COMPOUND that got no reply says nothing about the handle.
        let res = client.compound(ops).await.map_err(|_| ProbeRefusal::NoVerdict)?;
        if res.status != 0 {
            return Err(nfs_v4::wire::Nfs4Status::from_u32(res.status).into());
        }
        match res.results.get(1).map(|op| &op.data) {
            Some(ResOpData::Getattr(attrs)) => {
                let is_dir = attrs.ftype.as_ref().is_some_and(|ft| *ft == nfs_v4::wire::NfsFtype4::Dir);
                let fileid = attrs.fileid.unwrap_or(0);
                Ok((is_dir, fileid))
            },
            _ => Err(ProbeRefusal::Rejected),
        }
    }

    async fn probe_lookup(&self, dir: &[u8], name: &str) -> Result<Vec<u8>, ProbeRefusal> {
        use crate::proto::nfs4::types::{ArgOp, ResOpData};
        let mut client = self.client.lock().await;
        let ops = vec![ArgOp::Putfh(dir.to_vec()), ArgOp::Lookup(name.as_bytes().to_vec()), ArgOp::Getfh];
        let res = client.compound(ops).await.map_err(|_| ProbeRefusal::NoVerdict)?;
        if res.status != 0 {
            return Err(nfs_v4::wire::Nfs4Status::from_u32(res.status).into());
        }
        match res.results.last().map(|op| &op.data) {
            Some(ResOpData::Fh(fh)) => Ok(fh.clone()),
            _ => Err(ProbeRefusal::Rejected),
        }
    }
}

/// Escape check using an NFSv4 handle as the seed.
///
/// Wraps the handle in an `AnalyzerV4EscapeProbe` and delegates to
/// `find_escape_root`. Used when NFSv3 MOUNT fails but NFSv4 LOOKUP
/// acquired a handle.
async fn check_escape_v4_handle(fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>, addr: SocketAddr, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig) -> Option<FileHandle> {
    use crate::proto::nfs4::compound::Nfs4DirectClient;

    let client = match Nfs4DirectClient::connect_with_auth_proxy(addr, 0, 0, hostname, proxy).await {
        Ok(client) => client.with_stealth(stealth.clone()),
        Err(e) => {
            untested.push(Untested::new("F-2.1", export_path, format!("{NFS4_CONNECTION} failed: {}", causes(&e))));
            return None;
        },
    };

    let probe = AnalyzerV4EscapeProbe { client: tokio::sync::Mutex::new(client) };
    let config = EscapeConfig { btrfs_subvols: 8, max_root_scan: 100, announce: false };

    match find_escape_root(&probe, fh.as_bytes(), &config).await {
        EscapeRootOutcome::Success(result) => {
            findings.push(make_finding(
                &FindingSpec {
                    id: "F-2.1",
                    title: "Export escape possible -- filesystem root accessible via crafted handle",
                    desc: "subtree_check is disabled (Linux default). An attacker can craft a file \
                           handle targeting any inode on the filesystem, bypassing export boundaries.",
                    evidence: &format!("method={}, inode={}, fs_type={:?}, confidence={:.0}% (via NFSv4 fallback)", result.label, result.inode_number, result.fs_type, result.confidence * 100.0),
                    remediation: "Enable subtree_check in /etc/exports (caution -- impacts rename correctness).",
                    export: Some(export_path),
                },
                Severity::Critical,
            ));
            Some(result.root_handle)
        },
        EscapeRootOutcome::StaleNoRoot | EscapeRootOutcome::Unsupported => None,
        EscapeRootOutcome::NoVerdict => {
            untested.push(Untested::new("F-2.1", export_path, "escape probes went unanswered, so an escape was neither found nor ruled out"));
            None
        },
    }
}

// --- Checks that reach no verdict ---
//
// A check ends in one of three ways: it finds what it looks for, it rules it
// out, or it learns nothing. The third is recorded in `untested`, because a
// report that leaves the finding out reads as the second. What separates the
// second from the third is whether the server answered the question that was
// put to it:
//
//   - no reply, a reply that does not decode, or a status that reports
//     trouble of the server's own (`IO`, `SERVERFAULT`, `JUKEBOX`, `DELAY`)
//     is never an answer;
//   - a refusal answers a check that asks whether the server allows
//     something, and leaves open a check that asks what something is;
//   - a failure on the way to the export (no handle, a LOOKUP that fails)
//     answers nothing about the export.
//
// A check whose precondition is absent (the service is not offered, the
// version is not spoken, the file system is of another kind) records
// nothing: its finding does not apply.

/// The findings read off the listing of an export's root.
const ROOT_LISTING_CHECKS: [&str; 2] = ["F-7.3", "F-4.4"];

/// The findings about an export or its server that are only looked for once
/// `analyze` holds an NFSv3 handle for the export: without one they are not
/// tested, whatever NFSv4 shows.
const V3_HANDLE_CHECKS: [&str; 8] = ["F-7.3", "F-4.4", "F-4.6", "F-5.7", "F-5.10", "F-5.11", "F-5.12", "F-5.16"];

/// The findings about NFSv3 and MOUNT themselves that are looked for in the
/// same place. A server that does not speak NFSv3 cannot have them.
const V3_PROTOCOL_CHECKS: [&str; 4] = ["F-1.1", "F-5.8", "F-5.17", "F-7.2"];

/// The findings of the write probes (`--allow-write`).
const WRITE_PROBE_CHECKS: [&str; 3] = ["F-1.2", "F-4.1", "F-7.5"];

/// The findings of the uid 99999 write probe.
const SQUASH_CHECKS: [&str; 2] = ["F-1.2", "F-7.5"];

/// The findings both MOUNT's flavor list and SECINFO can raise. They are
/// untested only when neither source gave a list.
const MOUNT_FLAVOR_CHECKS: [&str; 3] = ["F-1.7", "F-3.7", "F-3.9"];

/// The findings read off an export's NFSv4 flavor list.
const SECINFO_CHECKS: [&str; 4] = ["F-3.4", "F-1.7", "F-3.7", "F-3.9"];

/// Every finding the per-export NFSv4 checks can raise.
const NFS4_EXPORT_CHECKS: [&str; 9] = ["F-3.4", "F-1.7", "F-3.7", "F-3.9", "F-3.6", "F-4.5", "F-5.13", "F-2.11", "F-2.12"];

/// The findings that are read off a file handle of the export, or probed
/// with one, whichever protocol the handle came from.
const HANDLE_CHECKS: [&str; 4] = ["F-2.1", "F-2.2", "F-2.3", "F-5.14"];

/// The findings read off the export list and its host lists.
const EXPORT_LIST_CHECKS: [&str; 2] = ["F-7.1", "F-7.7"];

/// The findings that go by the list of NFS versions: F-1.6 at host level
/// reads it, and the WebNFS probes (F-2.9) are sent for the versions on it.
const VERSION_LIST_CHECKS: [&str; 2] = ["F-1.6", "F-2.9"];

/// Reason recorded for a finding that is only looked for over NFSv3.
const NO_V3_HANDLE: &str = "only looked for with an NFSv3 handle, and none was obtained for this export";

/// Reason recorded when the listing of an export's root failed; the error follows.
const ROOT_NOT_LISTED: &str = "the export root could not be listed";

/// What failed, when the portmapper's DUMP did.
const PORTMAPPER_LIST_UNREAD: &str = "the portmapper's service list could not be read";

/// What failed, for a connection opened for the NFSv4 probes.
const NFS4_CONNECTION: &str = "the NFSv4 connection";

/// Reason recorded when the LOOKUP from the pseudo-root to the export failed;
/// the status or error follows.
const NFS4_LOOKUP_FAILED: &str = "the export could not be looked up over NFSv4";

/// Reason recorded for the SECINFO checks on an export at `/`. SECINFO names
/// an entry of the current directory (RFC 7530 sec. 16.31), and the root of
/// the namespace is an entry of none, so its flavors are not read. They are
/// no less the export's for that.
const NFS4_ROOT_EXPORT: &str = "the export is the root of the NFSv4 namespace, which SECINFO cannot name";

/// Record that the checks behind `ids` reached no verdict: on `export`, or
/// on the host as a whole when there is none to name.
fn not_tested(untested: &mut Vec<Untested>, ids: &[&str], export: Option<&str>, reason: &str) {
    untested.extend(ids.iter().map(|id| export.map_or_else(|| Untested::host(id, reason), |path| Untested::new(id, path, reason))));
}

/// Take back the records of `ids` made from index `from` on: another source
/// has given those findings their verdict.
fn forget(untested: &mut Vec<Untested>, from: usize, ids: &[&str]) {
    let mut index = 0;
    untested.retain(|u| {
        let keep = index < from || !ids.contains(&u.id.as_str());
        index += 1;
        keep
    });
}

/// The findings an export that gave no NFSv3 handle was not tested for.
///
/// The findings about the export or its server are listed whatever the
/// server speaks: [`V3_HANDLE_CHECKS`], F-1.3 when read probes were asked for
/// (`read_probes`), and the write probes' findings when those are allowed
/// (`write_probes`).
///
/// `v3_protocol` adds the findings about NFSv3 and MOUNT themselves; it is
/// set when the server speaks NFSv3 and `analyze` may use MOUNT. Of those,
/// the flavor findings SECINFO can also raise are left to it on a server
/// that speaks NFSv4 (`v4_served`), F-5.15 needs the portmapper
/// (`portmapper`), and F-1.8 is about a handle MOUNT gave and NFSv3 then
/// would not take (`mount_gave_handle`).
fn lost_without_v3_handle(read_probes: bool, write_probes: bool, v3_protocol: bool, v4_served: bool, portmapper: bool, mount_gave_handle: bool) -> Vec<&'static str> {
    let mut ids: Vec<&str> = V3_HANDLE_CHECKS.to_vec();
    if read_probes {
        ids.push("F-1.3");
    }
    if write_probes {
        ids.extend(WRITE_PROBE_CHECKS);
    }
    if v3_protocol {
        ids.extend(V3_PROTOCOL_CHECKS);
        if read_probes {
            ids.push("F-5.6");
        }
        if !v4_served {
            ids.extend(MOUNT_FLAVOR_CHECKS);
        }
        if portmapper {
            ids.push("F-5.15");
        }
        if mount_gave_handle {
            ids.push("F-1.8");
        }
    }
    ids
}

/// Record what an export that gave no file handle over either protocol was
/// not tested for: the checks that need a handle, and, on a server that
/// speaks NFSv4, the NFSv4 checks the fallback never reached (`why_v4` is
/// what stopped it).
fn no_file_handle(untested: &mut Vec<Untested>, export: &str, v4_served: bool, why_v4: &str) {
    not_tested(untested, &HANDLE_CHECKS, Some(export), "no file handle was obtained for this export");
    if v4_served {
        not_tested(untested, &NFS4_EXPORT_CHECKS, Some(export), why_v4);
    }
}

/// An error with its causes, on one line.
fn causes(e: &impl std::fmt::Display) -> String {
    format!("{e:#}").split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The value of a call that was given a time limit, or what to record when
/// there is none: `what` failed, or got no answer in time.
fn in_time<T, E: std::fmt::Display>(outcome: Result<Result<T, E>, tokio::time::error::Elapsed>, what: &str) -> Result<T, String> {
    match outcome {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(e)) => Err(format!("{what} failed: {}", causes(&e))),
        Err(_) => Err(format!("{what} got no answer in time")),
    }
}

/// Whether an RPC error is the server turning the call down: it read the
/// request and rejected the credential (RFC 5531 sec. 9, `AUTH_ERROR`), the
/// program, the version, the procedure or the arguments. Any other error is
/// a call that got no reply to go by.
const fn rpc_refused(e: &RpcError) -> bool {
    matches!(e, RpcError::Auth(_) | RpcError::ProgUnavail | RpcError::ProgMismatch { .. } | RpcError::ProcUnavail | RpcError::GarbageArgs)
}

/// The RPC error an `anyhow` error was built on, when there is one.
fn rpc_cause(e: &anyhow::Error) -> Option<&RpcError> {
    e.chain().find_map(|cause| cause.downcast_ref::<RpcError>())
}

/// The name of an NFSv3 status.
fn v3_status(status: nfsstat3) -> String {
    Nfs3Error::from_nfsstat3(status).map_or_else(|| "NFS3_OK".to_owned(), |e| e.to_string())
}

/// The status, when it reports trouble of the server's own and not a
/// decision about the request (`Nfs3Error::is_transient`).
fn troubled(status: nfsstat3) -> Option<Nfs3Error> {
    Nfs3Error::from_nfsstat3(status).filter(|status| status.is_transient())
}

/// Why a failed NFSv3 call is no answer to what it asked, or `None` when it
/// is one: a status that is the server's decision, or an RPC-level refusal.
///
/// For a check that asks whether the server allows something. A check that
/// asks what something is has no use for a refusal either, and records
/// every failure.
fn v3_no_answer(fault: &Nfs3Fault<RpcError>) -> Option<String> {
    match fault {
        Nfs3Fault::Status(status) if !status.is_transient() => None,
        Nfs3Fault::Rpc(e) if rpc_refused(e) => None,
        other => Some(other.to_string()),
    }
}

/// [`v3_no_answer`] for NFSv2, whose only status for trouble of the server's
/// own is `NFSERR_IO` (RFC 1094 sec. 2.3.1).
fn v2_no_answer(error: &nfs_v2::Nfs2Error<RpcError>) -> Option<String> {
    match error {
        nfs_v2::Nfs2Error::Status(status) if !matches!(status, nfs_v2::wire::Nfs2Stat::Io) => None,
        nfs_v2::Nfs2Error::Rpc(e) if rpc_refused(e) => None,
        other => Some(other.to_string()),
    }
}

/// Why a COMPOUND that walks to an export and then puts a question there is
/// no answer to the question, or `None` when it is one.
///
/// `sent` is the number of operations in the request and `question` how many
/// of them, at its end, put the question; the ones before only get there. A
/// status from one of those says the export was not reached, and so does not
/// answer for it; a status from the question itself is the server's answer,
/// unless it reports trouble of the server's own.
fn nfs4_no_answer(res: &nfs_v4::CompoundRes, sent: usize, question: usize) -> Option<String> {
    let status = res.nfs_status();
    if status.is_transient() {
        Some(format!("the server answered {status}"))
    } else if res.results.len() + question <= sent {
        Some(format!("{NFS4_LOOKUP_FAILED}: {status}"))
    } else {
        None
    }
}

/// Why a failed portmapper call left a check without a verdict, or `None`
/// when the host has no portmapper to ask and the check does not apply.
///
/// A refused connection to a portmapper that has not answered in this run is
/// a host that offers none. Once it has answered, or when the failure is
/// anything else (no reply, a reply that does not decode), the check applied
/// and learned nothing. `what` names the call that failed.
fn portmapper_gap(e: &anyhow::Error, answered_before: bool, what: &str) -> Option<String> {
    let refused = e.chain().any(|cause| cause.downcast_ref::<std::io::Error>().is_some_and(|io| io.kind() == std::io::ErrorKind::ConnectionRefused));
    (answered_before || !refused).then(|| format!("{what}: {}", causes(e)))
}

/// Whether a failed MNT is the server refusing the mount: a permission
/// status (RFC 1813 sec. 5.1.5, `MNT3ERR_ACCES` and `MNT3ERR_PERM`) or a
/// rejected credential. Anything else is a MNT that got no such answer.
fn mount_refused(e: &anyhow::Error) -> bool {
    use nfs_mount::MountError;
    use nfs_mount::wire::mountstat3;
    e.chain().any(|cause| match cause.downcast_ref::<MountError<RpcError>>() {
        Some(MountError::Status(status)) => matches!(status, mountstat3::MNT3ERR_ACCES | mountstat3::MNT3ERR_PERM),
        Some(MountError::Rpc(RpcError::Auth(_))) => true,
        _ => false,
    })
}

/// Why no export was analyzed although the server should have had a list to
/// give, or `None` when an empty list is the answer.
///
/// `mount` is how asking MOUNT went (`None` under `--skip-mountd`) and `walk`
/// why the NFSv4 namespace could not be walked. A server that speaks NFSv2
/// or NFSv3 has a MOUNT service, so its EXPORT failing is a list that was
/// not read; one that speaks only NFSv4 may have none, and then the walk is
/// the only source.
fn export_list_gap(nfs_versions: &[u32], mount: Option<Result<(), String>>, walk: Option<String>) -> Option<String> {
    match mount {
        // MOUNT answered: an empty list is the server exporting nothing.
        Some(Ok(())) => None,
        Some(Err(why)) if nfs_versions.iter().any(|v| matches!(v, 2 | 3)) => Some(format!("no export was analyzed: MOUNT EXPORT failed: {why}")),
        _ => walk.filter(|_| nfs_versions.contains(&4)).map(|why| format!("no export was analyzed: the NFSv4 namespace could not be walked: {why}")),
    }
}

/// The export's NFSv4 file handle: the root's for an empty path, else found
/// by a LOOKUP of each component from the root. `Err` is what to record when
/// there is none.
async fn nfs4_export_fh(client: &mut crate::proto::nfs4::compound::Nfs4DirectClient, components: &[&str]) -> Result<Vec<u8>, String> {
    use crate::proto::nfs4::types::ResOpData;
    if components.is_empty() {
        return client.get_root_fh().await.map_err(|e| format!("{NFS4_LOOKUP_FAILED}: {}", causes(&e)));
    }
    let ops = crate::proto::sideband::build_export_lookup_ops(components);
    let res = client.compound(ops).await.map_err(|e| format!("{NFS4_LOOKUP_FAILED}: {}", causes(&e)))?;
    if res.status != 0 {
        return Err(format!("{NFS4_LOOKUP_FAILED}: {}", res.nfs_status()));
    }
    res.results.iter().find_map(|op| if let ResOpData::Fh(fh) = &op.data { Some(fh.clone()) } else { None }).ok_or_else(|| format!("{NFS4_LOOKUP_FAILED}: the reply held no file handle"))
}

/// The parent of the directory at `fh`, by LOOKUPP.
///
/// `Ok(None)` is the server declining: `NFS4ERR_NOENT` at the top of its
/// tree (RFC 7530 sec. 16.14.4), or a refusal at the edge of an export.
/// `Err` is a LOOKUPP that got no such answer.
async fn nfs4_parent(client: &mut crate::proto::nfs4::compound::Nfs4DirectClient, fh: &[u8]) -> Result<Option<Vec<u8>>, String> {
    use crate::proto::nfs4::types::{ArgOp, ResOpData};
    let ops = vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Lookupp, ArgOp::Getfh];
    let res = client.compound(ops).await.map_err(|e| format!("LOOKUPP failed: {}", causes(&e)))?;
    if res.status != 0 {
        return if res.nfs_status().is_transient() { Err(format!("LOOKUPP failed: {}", res.nfs_status())) } else { Ok(None) };
    }
    res.results.iter().find_map(|op| if let ResOpData::Fh(fh) = &op.data { Some(fh.clone()) } else { None }).map(Some).ok_or_else(|| "the LOOKUPP reply held no file handle".to_owned())
}

/// The names in the directory at `fh`, from one READDIR.
///
/// A directory the server will not list shows no names, which is its
/// answer. `Err` is a READDIR that got no such answer.
async fn nfs4_names(client: &mut crate::proto::nfs4::compound::Nfs4DirectClient, fh: &[u8]) -> Result<Vec<String>, String> {
    use crate::proto::nfs4::types::{ArgOp, AttrRequest, ResOpData};
    let ops = vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Readdir { cookie: 0, cookieverf: [0; 8], dircount: 4096, maxcount: 65536, attr_request: AttrRequest::empty() }];
    let res = client.compound(ops).await.map_err(|e| format!("READDIR failed: {}", causes(&e)))?;
    if res.status != 0 {
        return if res.nfs_status().is_transient() { Err(format!("READDIR failed: {}", res.nfs_status())) } else { Ok(Vec::new()) };
    }
    match res.results.get(1).map(|op| &op.data) {
        Some(ResOpData::Readdir { entries, .. }) => Ok(entries.iter().map(|e| String::from_utf8_lossy(&e.name).into_owned()).filter(|n| n != "." && n != "..").collect()),
        _ => Err("the READDIR reply held no entries".to_owned()),
    }
}

// --- Per-export checks ---

/// Decide whether a single allowed-host ACL entry effectively exposes the export
/// to the whole network (F-7.1, RFC 2623 S2.6 host-based access control).
///
/// Catches four classes the old exact-string match missed:
///   - glob wildcards (`*`, `?`): `*`, `*.example.com`, `192.168.*` -- the ACL no
///     longer pins a specific host;
///   - the explicit world wildcards `0.0.0.0/0` and `::/0`;
///   - broad CIDRs: an IPv4 prefix shorter than /16 or an IPv6 prefix shorter
///     than /48 covers a large slice of the address space (e.g. `10.0.0.0/8`,
///     `0.0.0.0/1`, `::/1`);
///   - broad address/netmask exports: the `addr/255.0.0.0` form exports(5) also
///     accepts, whose leading-one count falls below the same /16 (IPv4) or /48
///     (IPv6) threshold.
fn is_world_accessible_host(host: &str) -> bool {
    // Glob metacharacters match arbitrary hostnames.
    if host.contains('*') || host.contains('?') {
        return true;
    }
    if let Some((addr, prefix)) = host.split_once('/') {
        // CIDR prefix-length form (e.g. 10.0.0.0/8).
        if let Ok(bits) = prefix.parse::<u8>() {
            if addr.parse::<std::net::Ipv4Addr>().is_ok() {
                return bits < 16;
            }
            if addr.parse::<std::net::Ipv6Addr>().is_ok() {
                return bits < 48;
            }
        }
        // address/netmask form -- exports(5) also accepts e.g. 10.0.0.0/255.0.0.0,
        // which showmount/MNTPROC_EXPORT echoes verbatim into allowed_hosts. Convert
        // the mask to a prefix length by counting leading one-bits and apply the same
        // broad-subnet threshold used for CIDR (F-7.1).
        if addr.parse::<std::net::Ipv4Addr>().is_ok()
            && let Ok(mask) = prefix.parse::<std::net::Ipv4Addr>()
        {
            return u32::from(mask).leading_ones() < 16;
        }
        if addr.parse::<std::net::Ipv6Addr>().is_ok()
            && let Ok(mask) = prefix.parse::<std::net::Ipv6Addr>()
        {
            return u128::from(mask).leading_ones() < 48;
        }
    }
    false
}

/// Check export ACLs for world-accessible exports (wildcard or empty host list).
///
/// An empty `allowed_hosts` list means the server uses `*` implicitly.
/// Glob wildcards and broad CIDRs also flag as open -- see `is_world_accessible_host`.
/// Exports whose host list was never seen (found through the NFSv4 pseudo-FS)
/// are not judged, and are recorded as not tested: NFSv4 has nothing like
/// MOUNT EXPORT, so who such an export is open to stays unknown.
fn check_export_acls(exports: &[ExportEntry], findings: &mut Vec<Finding>, untested: &mut Vec<Untested>) {
    for export in exports {
        if !export.hosts_known {
            not_tested(untested, &EXPORT_LIST_CHECKS, Some(&export.path), "the export was found through NFSv4, which does not show the hosts it is exported to");
        }
        let is_open = export.hosts_known && (export.allowed_hosts.is_empty() || export.allowed_hosts.iter().any(|h| is_world_accessible_host(h)));
        if is_open {
            findings.push(make_finding(
                &FindingSpec {
                    id: "F-7.1",
                    title: "Export accessible to all hosts (world-accessible export)",
                    desc: &format!("Export {} has no host restriction or uses a wildcard ACL.", export.path),
                    evidence: &format!("allowed_hosts={:?}", export.allowed_hosts),
                    remediation: "Restrict the export to specific IP ranges in /etc/exports.",
                    export: Some(&export.path),
                },
                Severity::High,
            ));
        }

        // FreeBSD-style truncated subnet detection (F-7.7 / OsGuess::FreeBsd signal).
        let truncated: Vec<&str> = export
            .allowed_hosts
            .iter()
            .filter(|h| {
                if h.contains('/') || h.contains('*') || h.contains('?') {
                    return false;
                }
                let octets: Vec<&str> = h.split('.').collect();
                (octets.len() == 2 || octets.len() == 3) && octets.iter().all(|o| o.parse::<u8>().is_ok())
            })
            .map(String::as_str)
            .collect();
        if !truncated.is_empty() {
            findings.push(make_finding(
                &FindingSpec {
                    id: "F-7.7",
                    title: "FreeBSD-style truncated subnet in export ACL (OS fingerprint)",
                    desc: &format!(
                        "Export {} uses truncated subnet notation ({}) without a mask. \
                         This format is characteristic of FreeBSD NFS servers.",
                        export.path,
                        truncated.join(", ")
                    ),
                    evidence: &format!("truncated_subnets={truncated:?}, FreeBSD OsGuess signal"),
                    remediation: "Informational -- verify the intended subnet scope matches the implied CIDR.",
                    export: Some(&export.path),
                },
                Severity::Info,
            ));
        }
    }
}

/// Detect the `insecure` export option by attempting MNT from an unprivileged port (F-7.2).
///
/// Linux rpc.mountd enforces `secure` by default, rejecting MOUNT requests from
/// source ports >= 1024. When the `insecure` option is set in `/etc/exports`, the
/// server accepts connections from any port, enabling unprivileged processes to
/// mount the export without root or `CAP_NET_BIND_SERVICE`.
///
/// Only the server refusing the mount is the `secure` option at work. A MNT
/// that fails any other way (the port could not be bound, mountd did not
/// answer) shows nothing, and is recorded as not tested.
async fn check_insecure_port(mount: &NfsMountClient, addr: SocketAddr, export_path: &str, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>, proxy: Option<&str>) {
    // Cannot control the source port through a SOCKS5 proxy.
    if proxy.is_some() {
        untested.push(Untested::new("F-7.2", export_path, "the source port of a MNT cannot be chosen through a SOCKS5 proxy"));
        return;
    }
    match mount.mount_unprivileged(addr, export_path).await {
        Ok(source_port) => {
            findings.push(make_finding(
                &FindingSpec {
                    id: "F-7.2",
                    title: "Export accepts connections from unprivileged ports (insecure)",
                    desc: &format!("Export {export_path} accepted a MOUNT MNT request from source port {source_port} (unprivileged). The `insecure` export option is active, allowing any user-space process to mount the export without root privileges."),
                    evidence: &format!("unprivileged_port_accepted=true, source_port={source_port}"),
                    remediation: "Remove the `insecure` option from /etc/exports. The default `secure` restricts MOUNT to privileged source ports (< 1024), requiring root or CAP_NET_BIND_SERVICE.",
                    export: Some(export_path),
                },
                Severity::Medium,
            ));
        },
        Err(e) if mount_refused(&e) => {
            tracing::debug!(%addr, %export_path, %e, "insecure port probe rejected (secure mode enforced)");
        },
        Err(e) => untested.push(Untested::new("F-7.2", export_path, format!("the MNT from an unprivileged port failed: {}", causes(&e)))),
    }
}

/// Flag execute-implies-read on Linux knfsd.
///
/// Linux knfsd's `nfsd_permission()` unconditionally adds `NFSD_MAY_OWNER_OVERRIDE`
/// to every file-open permission check. When READ is denied on a regular file,
/// the code falls back to checking `MAY_EXEC` -- if execute permission exists, READ
/// is allowed (C702 sec. 12.3.3). This means any file with mode `0111` (or any
/// execute bit set without the corresponding read bit) is readable via NFS by
/// anyone with execute permission. The behavior applies to every NFSv3 READ
/// because `NFSD_MAY_OWNER_OVERRIDE` is added unconditionally.
///
/// Emitted once per host at Low severity when the null-filename fingerprint
/// identifies the server as Linux knfsd. A probe that was never sent, or that
/// came back indeterminate, has not shown what the server is: on a host that
/// spoke NFS (`nfs_seen`) that is recorded as not tested.
fn check_execute_implies_read(impl_fingerprint: Option<&str>, nfs_seen: bool, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>) {
    let is_linux_knfsd = impl_fingerprint.is_some_and(|fp| fp.contains("Linux knfsd"));
    if !is_linux_knfsd {
        match impl_fingerprint {
            Some(fp) if fp.starts_with(INDETERMINATE) => untested.push(Untested::host("F-5.9", format!("the null-filename LOOKUP that identifies Linux knfsd reached no verdict: {fp}"))),
            None if nfs_seen => untested.push(Untested::host("F-5.9", "the null-filename LOOKUP that identifies Linux knfsd was not sent: no export gave a file handle")),
            _ => {},
        }
        return;
    }
    findings.push(make_finding(
        &FindingSpec {
            id: "F-5.9",
            title: "Execute-implies-read: execute-only files are readable via NFS on Linux knfsd",
            desc: "Linux knfsd's nfsd_permission() unconditionally adds NFSD_MAY_OWNER_OVERRIDE \
                   to every file-open check. When READ is denied on a regular file, it falls back \
                   to MAY_EXEC -- if execute permission exists, READ succeeds (C702 sec. 12.3.3). \
                   Files with execute-only permissions (e.g., mode 0111) are readable by any NFS \
                   client with execute access. This expands the readable file set beyond what \
                   mode bits indicate, potentially exposing secrets in execute-only scripts or \
                   binaries.",
            evidence: "Server fingerprinted as Linux knfsd (null-filename -> GARBAGE_ARGS). \
                       Execute-implies-read is a compile-time behavior in nfsd_permission(), \
                       not a runtime option.",
            remediation: "Do not rely on removing read permission to protect NFS-exported files. \
                          Use Kerberos (sec=krb5p) or filesystem ACLs to restrict access. \
                          Remove execute permission from files that should not be readable.",
            export: None,
        },
        Severity::Low,
    ));
}

/// Flag plaintext NFS transport when no RPCSEC_GSS privacy is advertised (F-3.1).
///
/// NFS defers confidentiality to the transport and specifies none (RFC 1813 S8).
/// RPCSEC_GSS (flavor 6) is the only auth flavor here that can carry krb5p wire
/// privacy; if no analyzed export advertises it, and absent NFS-over-TLS
/// (RFC 9289, opt-in and not probed), every payload and AUTH_SYS credential
/// crosses the wire in cleartext and is open to passive interception.
///
/// Backed solely by the MOUNT/SECINFO auth flavors already collected, so this is
/// emitted once per host at Info severity rather than asserting TLS is absent.
///
/// With no flavor list from any export there is no evidence either way, and
/// on a host that spoke NFS (`nfs_seen`) that is recorded as not tested.
fn check_plaintext_transport(exports: &[ExportAnalysis], nfs_seen: bool, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>) {
    // Emit only when a genuinely plaintext flavor (AUTH_SYS / AUTH_NONE) is
    // advertised AND no export offers RPCSEC_GSS (krb5/krb5i/krb5p). A
    // Kerberos-protected export advertises the GSS pseudo-flavors (now rendered as
    // "RPCSEC_GSS(krb5*)" by the flavor map), so this no longer false-positives on
    // a krb5p-only, encrypted export (F-3.1). If auth enumeration learned nothing,
    // `any_plaintext` is false and we stay silent for lack of transport evidence.
    let any_plaintext = exports.iter().any(|ea| ea.auth_methods.iter().any(|m| m == "AUTH_SYS" || m == "AUTH_NONE"));
    let any_gss = exports.iter().any(|ea| ea.auth_methods.iter().any(|m| m.contains("GSS")));
    if !any_plaintext || any_gss {
        if nfs_seen && exports.iter().all(|ea| ea.auth_methods.is_empty()) {
            untested.push(Untested::host("F-3.1", "no export's auth flavors were learned from MOUNT"));
        }
        return;
    }
    let flavors: Vec<String> = exports.iter().flat_map(|ea| ea.auth_methods.iter().cloned()).collect();
    findings.push(make_finding(
        &FindingSpec {
            id: "F-3.1",
            title: "NFS traffic is unencrypted  --  no RPCSEC_GSS privacy advertised",
            desc: "No analyzed export advertises RPCSEC_GSS (flavor 6), so krb5p wire \
                   privacy is unavailable. NFS defers confidentiality to the transport \
                   and specifies none (RFC 1813 S8); absent NFS-over-TLS (RFC 9289, \
                   opt-in) all file contents and AUTH_SYS credentials are sent in \
                   cleartext and can be passively intercepted.",
            evidence: &format!("auth_methods={flavors:?}"),
            remediation: "Require sec=krb5p (RPCSEC_GSS privacy) or wrap NFS in TLS \
                          (RFC 9289) / a VPN to protect data in transit.",
            export: None,
        },
        Severity::Info,
    ));
}

/// Flag exports that support only AUTH_SYS (F-1.1) or mixed AUTH_SYS + Kerberos (F-1.7).
///
/// AUTH_SYS is trivially spoofable  --  the server cannot verify UID/GID claims.
/// RFC 2623 S2.2.1 documents this weakness.
///
/// When BOTH AUTH_SYS and Kerberos are advertised on the same export, an attacker
/// can choose AUTH_SYS and bypass Kerberos entirely  --  there is no negotiation
/// that forces the stronger mechanism (RFC 2203 S5.2.1, RFC 2623 S5).
fn check_auth_methods(export_path: &str, auth_flavors: &[u32], findings: &mut Vec<Finding>) {
    let has_auth_sys = auth_flavors.contains(&1);
    // Kerberos: bare RPCSEC_GSS (6) or krb5 pseudo-flavors (390003-390005, IANA
    // RPC auth-flavor registry). Real krb5 exports typically advertise the
    // pseudo-flavors, not bare 6.
    let has_kerberos = auth_flavors.iter().any(|&f| f == 6 || (390_003..=390_005).contains(&f));
    if has_auth_sys && !has_kerberos {
        findings.push(make_finding(
            &FindingSpec {
                id: "F-1.1",
                title: "Export uses AUTH_SYS only (no Kerberos)",
                desc: "AUTH_SYS authentication is trivially spoofable  --  the server cannot \
                       verify the client's UID/GID claims (RFC 2623 S2.2.1).",
                evidence: &format!("auth_flavors={auth_flavors:?}"),
                remediation: "Enable sec=krb5p in /etc/exports and configure Kerberos.",
                export: Some(export_path),
            },
            Severity::High,
        ));
    } else if has_auth_sys && has_kerberos {
        // Mixed flavors: Kerberos is deployed but not enforced. An attacker
        // simply sends AUTH_SYS requests (RFC 2203 S5.2.1: no facility to
        // negotiate mechanism). A MITM can also strip krb5 entries from the
        // MOUNT flavor list (RFC 2623 S5) or from SECINFO (RFC 7530 S19).
        findings.push(make_finding(
            &FindingSpec {
                id: "F-1.7",
                title: "Mixed auth flavors allow RPCSEC_GSS downgrade to AUTH_SYS",
                desc: "The export advertises both AUTH_SYS and RPCSEC_GSS (Kerberos). An attacker \
                       can choose AUTH_SYS and bypass Kerberos entirely  --  there is no negotiation \
                       that forces the stronger mechanism (RFC 2203 S5.2.1). A MITM can also strip \
                       the krb5 entries from the MOUNT flavor list to force legitimate clients onto \
                       AUTH_SYS (RFC 2623 S5).",
                evidence: &format!("auth_flavors={auth_flavors:?}"),
                remediation: "Remove AUTH_SYS from exports that require Kerberos authentication: \
                              use sec=krb5 (or krb5i/krb5p) exclusively in /etc/exports.",
                export: Some(export_path),
            },
            Severity::High,
        ));
    }

    // AUTH_DH (flavor 3): obsolete, uses 192-bit DH / 56-bit DES (RFC 5531 S14).
    if auth_flavors.contains(&3) {
        findings.push(make_finding(
            &FindingSpec {
                id: "F-3.7",
                title: "AUTH_DH advertised (cryptographically broken)",
                desc: "The export advertises AUTH_DH (flavor 3), which uses 192-bit Diffie-Hellman \
                       key exchange and 56-bit DES encryption. Both are trivially factorable by \
                       modern standards. RFC 5531 S14: 'AUTH_DH [...] is considered obsolete and \
                       insecure; see [RFC2695].'",
                evidence: &format!("auth_flavors={auth_flavors:?}"),
                remediation: "Remove AUTH_DH from the export's security configuration. Use \
                              sec=krb5p for authenticated and integrity-protected access.",
                export: Some(export_path),
            },
            Severity::Medium,
        ));
    }

    // AUTH_SHORT (flavor 2): opaque server-issued session credential replayable
    // from wire captures without knowing the original UID/GID.
    if auth_flavors.contains(&2) {
        findings.push(make_finding(
            &FindingSpec {
                id: "F-3.9",
                title: "AUTH_SHORT session credentials advertised",
                desc: "The export advertises AUTH_SHORT (flavor 2). After an initial AUTH_SYS \
                       call, the server may return an AUTH_SHORT verifier containing an opaque \
                       shorthand credential. This shorthand is not cryptographically bound to \
                       the original identity (RFC 1057 S9.2, RFC 5531 Appendix A). An attacker \
                       who captures the AUTH_SHORT token from the wire can replay it to \
                       impersonate the original client without knowing their UID/GID.",
                evidence: &format!("auth_flavors={auth_flavors:?}"),
                remediation: "AUTH_SHORT is a legacy optimization. Use sec=krb5p to eliminate \
                              replayable session credentials.",
                export: Some(export_path),
            },
            Severity::Low,
        ));
    }
}

/// Test whether the filesystem root is reachable via a crafted handle (F-2.1).
///
/// Runs `find_escape_root` (engine/escape.rs) through `Nfs3EscapeProbe`: the
/// static root-inode table, BTRFS subvolumes (8), the filesystem-specific
/// constructors, then a brute-force inode scan up to 100. A constructed
/// candidate counts when GETATTR shows a directory that is not the export
/// itself, or is refused with ACCES/PERM; a brute-force hit must be a
/// directory other than the export that is also its own parent via LOOKUP "..".
///
/// Returns the confirmed filesystem-root handle when an escape is found (so the
/// --test-read probes can walk from it), else None. The finding is appended only
/// on confirmation.
async fn check_escape(nfs3: &Nfs3Client, export_fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>) -> Option<FileHandle> {
    let probe = Nfs3EscapeProbe { client: nfs3 };
    let config = EscapeConfig { btrfs_subvols: 8, max_root_scan: 100, announce: false };

    match find_escape_root(&probe, export_fh.as_bytes(), &config).await {
        EscapeRootOutcome::Success(result) => {
            findings.push(make_finding(
                &FindingSpec {
                    id: "F-2.1",
                    title: "Export escape possible -- filesystem root accessible via crafted handle",
                    desc: "subtree_check is disabled (Linux default). An attacker can craft a file \
                           handle targeting any inode on the filesystem, bypassing export boundaries.",
                    evidence: &format!("method={}, inode={}, fs_type={:?}, confidence={:.0}%", result.label, result.inode_number, result.fs_type, result.confidence * 100.0),
                    remediation: "Enable subtree_check in /etc/exports (caution -- impacts rename correctness).",
                    export: Some(export_path),
                },
                Severity::Critical,
            ));
            Some(result.root_handle)
        },
        EscapeRootOutcome::StaleNoRoot | EscapeRootOutcome::Unsupported => None,
        EscapeRootOutcome::NoVerdict => {
            untested.push(Untested::new("F-2.1", export_path, "escape probes went unanswered, so an escape was neither found nor ruled out"));
            None
        },
    }
}

// Nfs3EscapeProbe eliminated -- uses Nfs3EscapeProbe from engine/escape.rs

/// Most entries of an export's root directory the per-entry checks read.
///
/// The server chooses the page size and when the listing ends
/// (RFC 1813 sec. 3.3.17), so a paging loop with no bound of its own runs for
/// as long as a server keeps answering "more": for ever, against one that
/// never says otherwise.
const MAX_ROOT_ENTRIES: usize = 10_000;

/// Count the entries in the first READDIRPLUS page of a directory.
async fn count_readdirplus(nfs3: &Nfs3Client, fh: &FileHandle) -> Result<u32, Nfs3Fault<RpcError>> {
    let page = nfs3.list_dir_page(fh, 0, cookieverf3([0u8; 8])).await?;
    Ok(u32::try_from(page.entries.len()).unwrap_or(u32::MAX))
}

/// Check for NFSv2 downgrade risk: v2 registered alongside v3/v4.
///
/// NFSv2 has zero security negotiation (RFC 2623 S2.7). If the server also
/// requires Kerberos for v3, an attacker can explicitly request v2 to bypass it.
/// Check for NFSv2 downgrade risk (F-1.6).
///
/// NFSv2 has zero security negotiation (RFC 2623 S2.7). If the server
/// registers v2 alongside v3/v4, a client can request v2 explicitly to
/// bypass sec=krb5 or other v3+ security requirements.
fn check_v2_downgrade(nfs_versions: &[u32], findings: &mut Vec<Finding>) {
    let has_v2 = nfs_versions.contains(&2);
    let has_v3_or_v4 = nfs_versions.iter().any(|&v| v >= 3);
    if has_v2 && has_v3_or_v4 {
        findings.push(make_finding(
            &FindingSpec {
                id: "F-1.6",
                title: "NFSv2 enabled alongside NFSv3/v4 (downgrade attack risk)",
                desc: "NFSv2 supports only AUTH_SYS and has no security negotiation (RFC 2623 S2.7). \
                       A client can request NFSv2 explicitly to bypass sec=krb5 configured on v3/v4.",
                evidence: &format!("registered_versions={nfs_versions:?}"),
                remediation: "Disable NFSv2 in /etc/nfs.conf: vers2=n",
                export: None,
            },
            Severity::High,
        ));
    }
}

/// Detect NIS (ypserv/ypbind) co-hosted with NFS.
///
/// ypserv (program 100004) registered in portmapper means NIS is running.
/// An attacker who discovers the NIS domain name can dump credential maps
/// without authentication.
///
/// `portmapper_seen` is whether the portmapper has answered in this run; see
/// [`portmapper_gap`] for what a failed DUMP means with and without it.
async fn run_nis_check(portmap: &PortmapClient, addr: SocketAddr, portmapper_seen: bool, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>) {
    let nis = match portmap.detect_nis(addr).await {
        Ok(nis) => nis,
        Err(e) => {
            untested.extend(portmapper_gap(&e, portmapper_seen, PORTMAPPER_LIST_UNREAD).map(|why| Untested::host("F-5.3", why)));
            return;
        },
    };
    if nis.ypserv_present {
        findings.push(make_finding(
            &FindingSpec {
                id: "F-5.3",
                title: "NIS (ypserv) co-hosted with NFS  --  credential maps may be accessible",
                desc: "ypserv (program 100004) is registered in the portmapper. An attacker who \
                       discovers the NIS domain name can extract passwd.byname, shadow.byname, \
                       and group.byname maps without authentication.",
                evidence: &format!("ypserv_port={:?}, ypbind_present={}", nis.ypserv_port, nis.ypbind_present),
                remediation: "Migrate from NIS to LDAP/Kerberos. If NIS is required, restrict \
                              ypserv to specific IP ranges via /etc/hosts.allow.",
                export: None,
            },
            Severity::High,
        ));
    }
}

/// Estimate portmapper UDP amplification factor.
///
/// The estimate comes from the DUMP entry count fetched over TCP (see
/// `PortmapClient::measure_amplification`), not a UDP measurement.
/// A DUMP response much larger than the request means the host can be
/// weaponized as a DDoS reflector. Factor >10x is considered significant.
///
/// `portmapper_seen` is whether the portmapper has answered in this run; see
/// [`portmapper_gap`] for what a failed DUMP means with and without it.
async fn run_amplification_check(portmap: &PortmapClient, addr: SocketAddr, portmapper_seen: bool, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>) {
    let amp = match portmap.measure_amplification(addr).await {
        Ok(amp) => amp,
        Err(e) => {
            untested.extend(portmapper_gap(&e, portmapper_seen, PORTMAPPER_LIST_UNREAD).map(|why| Untested::host("F-3.2", why)));
            return;
        },
    };
    if amp.factor >= 10.0 {
        findings.push(make_finding(
            &FindingSpec {
                id: "F-3.2",
                title: "Portmapper UDP amplification factor >= 10x (DDoS risk)",
                desc: "The portmapper responds to UDP DUMP requests with a response significantly \
                       larger than the request. This can be exploited for UDP reflection DDoS attacks.",
                evidence: &format!("request={}B, response={}B, factor={:.1}x", amp.request_bytes, amp.response_bytes, amp.factor),
                remediation: "Filter UDP port 111 at the firewall. Disable portmapper if not required.",
                export: None,
            },
            Severity::Medium,
        ));
    }
}

/// The forms a WebNFS multi-component LOOKUP takes (RFC 2054 sec. 6.1), each
/// naming the same file. A canonical path that does not start with a slash is
/// evaluated from the directory the public handle stands for; one that does
/// is evaluated from the server's root, which is the form that reaches past
/// the public directory; and a first byte of 0x80 introduces a path in the
/// server's own syntax. Which of them a server honours is the measure of what
/// the public handle gives away.
const WEBNFS_SHADOW_PATHS: [(&str, &[u8]); 3] = [("relative to the public directory", b"etc/shadow"), ("absolute from the server's root", b"/etc/shadow"), ("native", b"\x80/etc/shadow")];

/// Whether a reply verifier is the token a server with RPC-with-TLS answers
/// the AUTH_TLS probe with: AUTH_NONE, with the eight bytes "STARTTLS" as its
/// body (RFC 9289 sec. 4.1).
fn is_starttls(verf: Option<&onc_rpc_client::rpc::opaque_auth<'_>>) -> bool {
    verf.is_some_and(|v| v.flavor == onc_rpc_client::rpc::auth_flavor::AUTH_NULL && v.body.as_ref() == b"STARTTLS")
}

/// One line of evidence for a multi-component LOOKUP that succeeded.
fn webnfs_lookup_evidence(form: &str, path: &[u8], attrs: Option<(u32, u32, u32, u64)>) -> String {
    let shown = crate::shell::name::escape_path(path);
    match attrs {
        Some((uid, gid, mode, size)) => format!("; multi-component LOOKUP '{shown}' ({form}) succeeded: uid={uid}, gid={gid}, mode={mode:#o}, size={size}"),
        None => format!("; multi-component LOOKUP '{shown}' ({form}) succeeded"),
    }
}

/// Probe the WebNFS public file handle (XNFS Appendix E).
///
/// WebNFS defines a well-known handle (all-zero for v2, zero-length for v3)
/// that any client can use without going through MOUNT. If the server answers
/// a GETATTR or LOOKUP on this handle, MOUNT's export ACLs are bypassed
/// entirely -- no privileged port needed, no hostname check, no auth flavor
/// negotiation. Typical on Solaris, some NetApp configurations, and embedded
/// RTOS NFS servers (VxWorks).
///
/// A server that turns the handle down has answered. A probe that could not
/// be sent, or got no such answer, is recorded as not tested unless the
/// other version's probe found the handle accepted.
async fn check_webnfs_public_handle(addr: SocketAddr, nfs_port: u16, nfs_versions: &[u32], findings: &mut Vec<Finding>, untested: &mut Vec<Untested>, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) {
    stealth.wait().await;

    let nfs_addr = SocketAddr::new(addr.ip(), nfs_port);
    let mut gaps: Vec<String> = Vec::new();

    // NFSv3 public handle: zero-length (send a GETATTR with an empty fh).
    if nfs_versions.contains(&3) {
        match webnfs_v3_probe(nfs_addr, findings, proxy, stealth, timeout).await {
            Ok(true) => return,
            Ok(false) => {},
            Err(why) => gaps.push(why),
        }
    }

    // NFSv2 public handle: all-zero 32 bytes.
    if nfs_versions.contains(&2) {
        match webnfs_v2_probe(nfs_addr, findings, proxy, hostname, stealth, timeout).await {
            Ok(true) => return,
            Ok(false) => {},
            Err(why) => gaps.push(why),
        }
    }

    untested.extend(gaps.into_iter().map(|why| Untested::host("F-2.9", why)));
}

/// GETATTR on the NFSv3 public handle, and the multi-component LOOKUPs when
/// it is accepted. `Ok(true)` is F-2.9 raised, `Ok(false)` the server turning
/// the handle down, `Err` what to record for a probe that showed neither.
async fn webnfs_v3_probe(nfs_addr: SocketAddr, findings: &mut Vec<Finding>, proxy: Option<&str>, stealth: &StealthConfig, timeout: std::time::Duration) -> Result<bool, String> {
    use onc_rpc_client::transport::direct::DirectTransport;
    use onc_rpc_client::transport::tokio::TokioIo;

    let stream = in_time(tokio::time::timeout(timeout, connect_tcp(nfs_addr, proxy)).await, "the connection for the NFSv3 public-handle probe")?;
    let transport = DirectTransport::new(TokioIo::new(stream));
    let empty_fh = FileHandle::from_bytes(&[]);
    let client = nfs_v3::Nfs3Client::new(transport);
    let attrs = match client.attrs(&empty_fh).await {
        Ok(attrs) => attrs,
        Err(e) => return v3_no_answer(&e).map_or(Ok(false), |why| Err(format!("GETATTR on the NFSv3 public handle failed: {why}"))),
    };
    // Public handle accepted -- try multi-component LOOKUP to prove
    // the full bypass (XNFS Appendix E: "A LOOKUP request that uses
    // the public filehandle can provide a pathname containing multiple
    // components"), in each form RFC 2054 sec. 6.1 defines.
    let mut evidence = format!("NFSv3 public handle (zero-length) returned attrs: uid={}, gid={}, mode={:#o}", attrs.uid, attrs.gid, attrs.mode);
    for (form, path) in WEBNFS_SHADOW_PATHS {
        stealth.wait().await;
        if let Ok((_, found)) = client.resolve(&empty_fh, path).await {
            evidence.push_str(&webnfs_lookup_evidence(form, path, found.map(|a| (a.uid, a.gid, a.mode, a.size))));
        }
    }
    findings.push(make_finding(
        &FindingSpec {
            id: "F-2.9",
            title: "WebNFS public file handle accepted (MOUNT bypass)",
            desc: "The server responds to requests using the WebNFS public file handle \
                       (zero-length for NFSv3, per XNFS Appendix E). This gives any client \
                       access to the public export without going through the MOUNT protocol, \
                       bypassing export ACLs, hostname restrictions, and privileged-port checks. \
                       A multi-component LOOKUP on the public handle can reach any file in \
                       a single RPC without walking the directory tree.",
            evidence: &evidence,
            remediation: "Disable WebNFS on the server. On Solaris: remove the 'public' share option. On NetApp: nfs.webnfs.enable off.",
            export: None,
        },
        Severity::Critical,
    ));
    Ok(true)
}

/// [`webnfs_v3_probe`] for the NFSv2 public handle.
async fn webnfs_v2_probe(nfs_addr: SocketAddr, findings: &mut Vec<Finding>, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) -> Result<bool, String> {
    use onc_rpc_client::rpc::opaque_auth;
    use onc_rpc_client::transport::direct::DirectTransport;
    use onc_rpc_client::transport::tokio::TokioIo;

    let stream2 = in_time(tokio::time::timeout(timeout, connect_tcp(nfs_addr, proxy)).await, "the connection for the NFSv2 public-handle probe")?;
    let cred = AuthSys::new(0, 0, hostname);
    let opaque = cred.to_opaque_auth(crate::proto::auth::next_stamp());
    let transport2 = DirectTransport::with_auth(TokioIo::new(stream2), opaque, opaque_auth::default());
    let client = nfs_v2::Nfs2Client::new(transport2);
    let zero_fh = nfs_v2::wire::Nfs2FileHandle([0u8; 32]);
    let attrs = match client.getattr(&zero_fh).await {
        Ok(attrs) => attrs,
        Err(e) => return v2_no_answer(&e).map_or(Ok(false), |why| Err(format!("GETATTR on the NFSv2 public handle failed: {why}"))),
    };
    let mut evidence = format!("NFSv2 public handle (all-zero) returned attrs: uid={}, gid={}, mode={:#o}, size={}", attrs.uid, attrs.gid, attrs.mode, attrs.size);
    // Multi-component LOOKUP (RFC 2054 sec. 6): the whole path as the
    // name of one LOOKUP on the public handle. Walking it a component
    // at a time would be ordinary LOOKUPs and show nothing about
    // WebNFS.
    for (form, path) in WEBNFS_SHADOW_PATHS {
        stealth.wait().await;
        if let Ok((_, a)) = client.lookup(&zero_fh, path).await {
            evidence.push_str(&webnfs_lookup_evidence(form, path, Some((a.uid, a.gid, a.mode, u64::from(a.size)))));
        }
    }
    findings.push(make_finding(
        &FindingSpec {
            id: "F-2.9",
            title: "WebNFS public file handle accepted (MOUNT bypass)",
            desc: "The server responds to requests using the WebNFS public file handle \
                       (all-zero 32 bytes for NFSv2, per XNFS Appendix E). This gives any \
                       client access to the public export without going through the MOUNT \
                       protocol, bypassing export ACLs and hostname restrictions.",
            evidence: &evidence,
            remediation: "Disable WebNFS on the server.",
            export: None,
        },
        Severity::Critical,
    ));
    Ok(true)
}

/// Checks that work with any file handle (no v3 client or specific version needed).
///
/// Shared between the v3 main path and the v4 fallback path.
async fn run_handle_checks(addr: SocketAddr, nfs_port: u16, fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) {
    check_windows_signing(fh, export_path, findings);
    check_handle_entropy(fh, export_path, findings);
    check_nfs_acl(addr, nfs_port, fh, export_path, findings, untested, proxy, hostname, stealth, timeout).await;
}

/// Check Windows file handle signing status.
///
/// All-zero HMAC bytes mean signing is disabled  --  arbitrary handle forgery is possible.
///
/// Two detection paths: `fingerprint_os` recognises 32-byte v3 handles; the new
/// `detect_windows_handle_version` also catches 28-byte v4.1 handles.
fn check_windows_signing(fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>) {
    let os = FileHandleAnalyzer::fingerprint_os(fh);
    let is_windows = os == OsGuess::Windows || FileHandleAnalyzer::detect_windows_handle_version(fh) == Some(WindowsHandleVersion::V41);
    if !is_windows {
        return;
    }
    let version_label = match FileHandleAnalyzer::detect_windows_handle_version(fh) {
        Some(WindowsHandleVersion::V3) => "NFSv3 (32-byte)",
        Some(WindowsHandleVersion::V41) => "NFSv4.1 (28-byte)",
        None => "unknown",
    };
    if FileHandleAnalyzer::check_windows_signing(fh) == SigningStatus::Disabled {
        findings.push(make_finding(
            &FindingSpec {
                id: "F-2.3",
                title: "Windows NFS server has handle signing disabled",
                desc: &format!(
                    "The NFS server appears to be Windows ({version_label} handle format). \
                     The HMAC signature bytes in the file handle are all zero, meaning handle \
                     signing is disabled. Any handle value can be forged to access arbitrary files.",
                ),
                evidence: &format!("handle_hex={}, version={version_label}", fh.to_hex()),
                remediation: "Enable NFS handle signing in Windows Server NFS configuration.",
                export: Some(export_path),
            },
            Severity::Critical,
        ));
    }
}

/// Check file handle entropy to assess brute-force resistance.
///
/// Low-entropy handles (< 16 bits) can be brute-forced quickly at NFS speeds.
fn check_handle_entropy(fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>) {
    let entropy = FileHandleAnalyzer::estimate_entropy(fh);
    if entropy.entropy_bits < 16.0 {
        findings.push(make_finding(
            &FindingSpec {
                id: "F-2.2",
                title: "File handle has low entropy  --  brute-force feasible",
                desc: "The file handle contains fewer than 16 bits of randomness. At 10,000 \
                       attempts/sec (typical NFS), the entire handle space can be enumerated quickly.",
                evidence: &format!("entropy_bits={:.1}, brute_force_seconds={:.0}, random_fields={:?}", entropy.entropy_bits, entropy.brute_force_seconds, entropy.random_fields),
                remediation: "Use a filesystem with higher handle entropy (e.g., XFS UUID-based fsid).",
                export: Some(export_path),
            },
            Severity::Medium,
        ));
    }
}

/// Probe whether a specific file is readable with given uid/gid credentials,
/// harvesting any metadata the server leaks in denial responses.
///
/// Uses raw wire-level LOOKUP and READ instead of the domain API so the
/// `post_op_attr` from failure arms (`LOOKUP3resfail.dir_attributes`,
/// `READ3resfail.file_attributes`) is captured. Linux knfsd populates these
/// even on `NFS3ERR_ACCES` / `NFS3ERR_PERM` (fs/nfsd/nfs3xdr.c), disclosing uid,
/// gid, size, and mode for files the caller cannot access (RFC 1813 sec. 3.1).
///
/// The third value is set when the probe got no answer about the file: a
/// call with no reply, or a status that reports trouble of the server's own.
/// A refusal and a missing file are answers.
async fn probe_file_access(nfs3: &Nfs3Client, root_fh: &FileHandle, path: &str, uid: u32, gid: u32, via_escape: bool) -> (FileAccessTest, Vec<LeakedMetadata>, Option<String>) {
    let mut result = FileAccessTest { path: path.to_owned(), uid, gid, readable: false, preview: None, via_escape };
    let mut leaks: Vec<LeakedMetadata> = Vec::new();

    // Create a client with the specified credentials so the server sees
    // the correct uid/gid for permission checks.
    let test_client = nfs3.with_credential(Credential::Sys(AuthSys::with_groups(uid, gid, &[gid], nfs3.machinename())), uid, gid);

    // Walk path components using raw LOOKUP to capture failure-arm metadata.
    let mut current = root_fh.clone();
    let mut walked = String::new();
    for component in path.split('/').filter(|c| !c.is_empty()) {
        let args = LOOKUP3args { what: diropargs3 { dir: current.to_nfs_fh3(), name: filename3(Opaque::owned(component.as_bytes().to_vec())) } };
        match test_client.lookup(&args).await {
            Ok(Nfs3Result::Ok(ok)) => {
                current = FileHandle::from_nfs_fh3(&ok.object);
                if !walked.is_empty() {
                    walked.push('/');
                }
                walked.push_str(component);
            },
            Ok(Nfs3Result::Err((status, fail))) => {
                // Harvest leaked attrs from the denial's post_op_attr (RFC 1813 sec. 3.3.3).
                if matches!(status, nfsstat3::NFS3ERR_ACCES | nfsstat3::NFS3ERR_PERM)
                    && let Nfs3Option::Some(ref attrs) = fail.dir_attributes
                {
                    let leaked_path = if walked.is_empty() { component.to_owned() } else { format!("{walked}/{component}") };
                    leaks.push(LeakedMetadata { operation: "LOOKUP", path: leaked_path, uid: attrs.uid, gid: attrs.gid, size: attrs.size, mode: attrs.mode });
                }
                return (result, leaks, troubled(status).map(|status| format!("LOOKUP failed: {status}")));
            },
            Ok(_) => return (result, leaks, Some("the LOOKUP reply had a shape this client does not know".to_owned())),
            Err(e) => return (result, leaks, Some(format!("LOOKUP failed: {e}"))),
        }
    }

    // Attempt READ using the raw wire call to capture failure-arm metadata.
    let read_args = READ3args { file: current.to_nfs_fh3(), offset: 0, count: 128 };
    let gap = match test_client.read(&read_args).await {
        Ok(Nfs3Result::Ok(ok)) => {
            result.readable = true;
            result.preview = Some(String::from_utf8_lossy(ok.data.0.as_ref()).chars().take(64).collect());
            None
        },
        Ok(Nfs3Result::Err((status, fail))) => {
            if matches!(status, nfsstat3::NFS3ERR_ACCES | nfsstat3::NFS3ERR_PERM)
                && let Nfs3Option::Some(ref attrs) = fail.file_attributes
            {
                leaks.push(LeakedMetadata { operation: "READ", path: path.to_owned(), uid: attrs.uid, gid: attrs.gid, size: attrs.size, mode: attrs.mode });
            }
            troubled(status).map(|status| format!("READ failed: {status}"))
        },
        Ok(_) => Some("the READ reply had a shape this client does not know".to_owned()),
        Err(e) => Some(format!("READ failed: {e}")),
    };

    (result, leaks, gap)
}

/// Format OS and filesystem fingerprint as a human-readable string.
///
/// Combines handle-based fingerprinting with the NFS version matrix as a
/// secondary signal. Windows Server NFS supports v3 + v4.1 but NOT v2 or
/// v4.0. A version pattern of [v3, v4] without v2 is suggestive of Windows,
/// though not conclusive -- portmapper registers program version 4 without
/// distinguishing 4.0 from 4.1 (minor versions are negotiated inside the
/// NFSv4 COMPOUND, not at the portmapper level).
fn check_os_fingerprint(fh: &FileHandle, nfs_versions: &[u32]) -> String {
    let os = FileHandleAnalyzer::fingerprint_os(fh);
    let fs = FileHandleAnalyzer::fingerprint_fs(fh);

    let has_v2 = nfs_versions.contains(&2);
    let has_v3 = nfs_versions.contains(&3);
    let has_v4 = nfs_versions.contains(&4);
    let windows_version_pattern = has_v3 && has_v4 && !has_v2;

    match os {
        OsGuess::Windows if windows_version_pattern => "Windows/Unknown (version pattern: v3+v4, no v2 corroborates)".to_owned(),
        OsGuess::Windows => "Windows/Unknown".to_owned(),
        OsGuess::Unknown if windows_version_pattern && FileHandleAnalyzer::detect_windows_handle_version(fh).is_some() => {
            let ver = match FileHandleAnalyzer::detect_windows_handle_version(fh) {
                Some(WindowsHandleVersion::V3) => "NFSv3",
                Some(WindowsHandleVersion::V41) => "NFSv4.1",
                None => unreachable!(),
            };
            format!("Windows(probable)/{ver} handle (version pattern: v3+v4, no v2; portmapper does not distinguish v4.0 from v4.1)")
        },
        _ => format!("{os:?}/{fs:?}"),
    }
}

// --- Missing check implementations ---

/// Check for BTRFS subvolume handle construction (F-2.4).
///
/// When the export handle fingerprints as BTRFS, additional subvolume
/// handles can be constructed that may resolve to sub-trees outside the export.
///
/// A candidate the server will not list is a subvolume that is not there, or
/// not the caller's to read. A listing that got no answer, of the export
/// itself or of a candidate, is recorded as not tested when nothing was found.
async fn check_btrfs_escape(nfs3: &Nfs3Client, export_fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>) {
    if FileHandleAnalyzer::fingerprint_fs(export_fh) != FsType::Btrfs {
        return;
    }
    // F-2.4 is scoped to reaching OTHER subvolumes (different subvol IDs), i.e.
    // outside the export. A bare GETATTR success proves nothing when the export
    // itself lives on the reconstructed subvolume (subvol 256, the typical export
    // target, is the first candidate). Require a working export baseline and confirm
    // each candidate resolves to content that DIFFERS from the export root.
    let export_count = match count_readdirplus(nfs3, export_fh).await {
        Ok(count) => count,
        Err(e) => return not_tested(untested, &["F-2.4"], Some(export_path), &format!("{ROOT_NOT_LISTED}: {e}")),
    };
    let candidates = FileHandleAnalyzer::construct_btrfs_subvol_handles(export_fh, 16);
    let mut hits = 0u32;
    let mut tried = 0u32;
    let mut unanswered = 0u32;
    for candidate in &candidates {
        // Skip a candidate that reconstructs the export's own handle -- resolving it
        // cannot demonstrate a boundary crossing.
        if candidate.root_handle == *export_fh {
            continue;
        }
        tried += 1;
        // A different entry count means a different directory (a different subvolume),
        // not the export's own subvolume root.
        match count_readdirplus(nfs3, &candidate.root_handle).await {
            Ok(count) if count != export_count => hits += 1,
            Ok(_) => {},
            Err(e) => unanswered += u32::from(v3_no_answer(&e).is_some()),
        }
    }
    if hits == 0 && unanswered > 0 {
        not_tested(untested, &["F-2.4"], Some(export_path), &format!("{unanswered} of {tried} subvolume probes got no answer"));
    }
    if hits > 0 {
        findings.push(make_finding(
            &FindingSpec {
                id: "F-2.4",
                title: "BTRFS subvolume handles resolve outside export boundary",
                desc: "The export filesystem is BTRFS. Constructed subvolume handles \
                       resolved to directories whose contents differ from the export \
                       root, indicating sub-trees outside the export are accessible \
                       via crafted handles.",
                evidence: &format!("candidates_tried={tried}, handles_resolved_outside={hits}"),
                remediation: "Use subtree_check or restrict to a single BTRFS subvolume per export.",
                export: Some(export_path),
            },
            Severity::High,
        ));
    }
}

/// Most LOOKUPs spent on completing the listing of an export's root.
///
/// One per entry that arrives without attributes or a handle: a handful on a
/// server with READDIRPLUS (its mount points), every entry on one without.
/// Each waits out the stealth delay, so the bound is set for a directory an
/// administrator laid out, not for one with ten thousand files in it.
const MAX_ROOT_LOOKUPS: usize = 256;

/// The root of an export as the per-entry checks need it.
struct ExportRoot {
    /// The file system the root itself is on.
    fsid: u64,
    /// Its entries, each with attributes and a handle where the server would
    /// give them.
    entries: Vec<nfs_v3::DirEntryPlus>,
}

/// List an export's root for the checks that look at its entries.
///
/// READDIRPLUS leaves the attributes and the handle out of an entry when it
/// chooses to, and the Linux server chooses to for exactly the entries F-7.3
/// is about: mount points. READDIR, all a server exported with `nordirplus`
/// offers, gives neither for any entry. `list_dir_filled` completes both
/// kinds with a LOOKUP.
///
/// Whatever keeps the checks from seeing the whole directory is recorded in
/// `untested`, so that a finding missing from the report is not read as a
/// finding ruled out.
async fn list_export_root(nfs3: &Nfs3Client, root_fh: &FileHandle, export_path: &str, untested: &mut Vec<Untested>) -> Option<ExportRoot> {
    let mut skip = |reason: String| not_tested(untested, &ROOT_LISTING_CHECKS, Some(export_path), &reason);
    let fsid = match nfs3.attrs(root_fh).await {
        Ok(attrs) => attrs.fsid,
        Err(e) => {
            skip(format!("GETATTR of the export root failed: {e}"));
            return None;
        },
    };
    let listing = match nfs3.list_dir_filled(root_fh, MAX_ROOT_ENTRIES, MAX_ROOT_LOOKUPS).await {
        Ok(listing) => listing,
        Err(e) => {
            skip(format!("{ROOT_NOT_LISTED}: {e}"));
            return None;
        },
    };
    if listing.truncated {
        skip(format!("only the first {MAX_ROOT_ENTRIES} entries of the export root were examined"));
    }
    let unexamined = listing.fill.refused + listing.fill.over_limit;
    if unexamined > 0 {
        skip(format!("{unexamined} entries of the export root could not be examined ({} refused LOOKUP, {} beyond the limit of {MAX_ROOT_LOOKUPS} LOOKUPs)", listing.fill.refused, listing.fill.over_limit));
    }
    Some(ExportRoot { fsid, entries: listing.entries })
}

/// Detect nohide/crossmnt sub-mount exposure (F-7.3).
///
/// An entry of the export's root that is on another file system than the root
/// is a file system mounted there and reachable through the export, which is
/// what `nohide` and `crossmnt` allow. Per RFC 1813 sec. 3.3.3 a server does
/// not otherwise let LOOKUP cross a mount point.
fn check_nohide(root_fsid: u64, entries: &[nfs_v3::DirEntryPlus], export_path: &str, findings: &mut Vec<Finding>) {
    // `..` is not inside the export: at the root of an exported file system
    // it can name a directory of the file system that one is mounted on.
    let submounts: Vec<&str> = entries.iter().filter(|e| e.name != "." && e.name != "..").filter(|e| e.attrs.is_some_and(|a| a.fsid != root_fsid)).map(|e| e.name.as_str()).collect();

    if !submounts.is_empty() {
        findings.push(make_finding(
            &FindingSpec {
                id: "F-7.3",
                title: "nohide/crossmnt active  --  sub-mounted filesystems are traversable",
                desc: "Directory entries within the export have different fsids, indicating \
                       nohide or crossmnt is set. RFC 1813 S3.3.3 states servers should not \
                       allow LOOKUP to cross mount points; these options override that.",
                evidence: &format!("sub_mounts={submounts:?}"),
                remediation: "Remove nohide/crossmnt from /etc/exports unless explicitly required.",
                export: Some(export_path),
            },
            Severity::Medium,
        ));
    }
}

/// Detect world-writable directories  --  symlink attack preconditions (F-4.4).
///
/// A world-writable directory in an export (regardless of owner -- the classic
/// /tmp vector is root-owned) is a prerequisite for symlink-based escape attacks.
/// The attacker can replace a directory entry with a symlink pointing to a
/// privileged path.
fn check_symlink_preconditions(entries: &[nfs_v3::DirEntryPlus], export_path: &str, findings: &mut Vec<Finding>) {
    for entry in entries.iter().filter(|e| e.name != "." && e.name != "..") {
        // An entry the server would say nothing about; `list_export_root`
        // has recorded that it went unexamined.
        let Some(ref attrs) = entry.attrs else { continue };
        // Flag ANY world-writable directory (mode & 0o002) regardless of owner. The
        // canonical symlink-escape target is a root-owned, world-writable, sticky dir
        // (/tmp, /var/tmp): any client can drop a symlink there no matter who owns it,
        // and AUTH_SYS lets the attacker assume any UID anyway. The F-4.4 precondition
        // is simply "writable directory" (F-4.4, docs/security/privesc/); owner UID is
        // evidence, not a gate.
        let is_dir = attrs.file_type == nfs_v3::FileType::Directory;
        let world_writable = (attrs.mode & 0o002) != 0;
        if is_dir && world_writable {
            findings.push(make_finding(
                &FindingSpec {
                    id: "F-4.4",
                    title: "World-writable directory  --  symlink attack possible",
                    desc: "A world-writable directory is present in the export. An attacker \
                           with write access can replace directory entries with symlinks \
                           pointing to privileged paths outside the export.",
                    evidence: &format!("path={export_path}/{} mode={:04o} uid={}", entry.name, attrs.mode, attrs.uid),
                    remediation: "Remove world-write permission from directories in NFS exports.",
                    export: Some(export_path),
                },
                Severity::High,
            ));
        }
    }
}

/// Remove the file a squash probe created, and say so when it stays.
///
/// The probes write only with `--allow-write`, on the promise that the file
/// is removed again. A REMOVE that fails breaks that promise, and a file left
/// behind also changes what the next probe sees: its CREATE would land on the
/// old file and report the old owner.
async fn remove_probe_file(client: &Nfs3Client, dir_fh: &FileHandle, export_path: &str) {
    if let Err(e) = client.unlink(dir_fh, PROBE_NAME).await
        && !e.is_not_found()
    {
        tracing::warn!(export = export_path, file = PROBE_NAME, error = %e, "the write probe's test file could not be removed and is still on the export; remove it by hand");
    }
}

/// The owner of the file a squash probe created, or what to record when it
/// cannot be read: CREATE need not return a handle (RFC 1813 sec. 3.3.8,
/// `post_op_fh3`), and the GETATTR can fail.
async fn probe_file_owner(nfs3: &Nfs3Client, created: Option<&FileHandle>) -> Result<u32, String> {
    let Some(fh) = created else { return Err("CREATE returned no handle for the test file, so its owner was not read".to_owned()) };
    nfs3.attrs(fh).await.map(|attrs| attrs.uid).map_err(|e| format!("GETATTR of the test file failed: {e}"))
}

/// Probe for `no_root_squash` by creating a test file as uid=0 (F-4.1, needs --allow-write).
///
/// Creates a temporary file with AUTH_SYS uid=0 credentials. If the resulting
/// file is owned by root (GETATTR uid=0), uid=0 was NOT remapped. Per RFC 1813
/// S4.4 and RFC 2623 S2.5, uid=0 should be squashed by default.
///
/// `squash_anon_uid` is the UID observed by the uid=99999 squash probe (run
/// first). It discriminates genuine `no_root_squash` from `all_squash+anonuid=0`:
/// under `all_squash+anonuid=0` a non-root write ALSO lands as uid 0, so reporting
/// F-4.1 there would point the operator at the wrong export option (that case is
/// F-7.5). F-4.1 is therefore emitted only when uid=0 lands as root AND the
/// non-root probe did NOT also land as root.
///
/// A real root is not refused on permission grounds, so a CREATE refused
/// that way is the squash at work and rules F-4.1 out. A CREATE that fails
/// any other way (a read-only export, no reply), or a test file whose owner
/// cannot be read, shows nothing and is recorded as not tested.
async fn check_no_root_squash(nfs3: &Nfs3Client, dir_fh: &FileHandle, export_path: &str, squash_anon_uid: Option<u32>, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>) {
    let root_client = nfs3.with_credential(Credential::Sys(AuthSys::with_groups(0, 0, &[], nfs3.machinename())), 0, 0);

    let created = match root_client.create_file(dir_fh, PROBE_NAME, sattr3::default()).await {
        Ok(created) => created,
        Err(e) => {
            if !e.is_permission_denied() {
                untested.push(Untested::new("F-4.1", export_path, format!("the test file could not be created as uid 0: {e}")));
            }
            return;
        },
    };

    // GETATTR to check the resulting ownership.
    let file_uid = probe_file_owner(nfs3, created.as_ref()).await;

    // Always attempt cleanup regardless of getattr result.
    remove_probe_file(&root_client, dir_fh, export_path).await;

    let file_uid = match file_uid {
        Ok(uid) => uid,
        Err(why) => return not_tested(untested, &["F-4.1"], Some(export_path), &why),
    };

    // If the uid=99999 probe ALSO landed as uid 0, every client UID is squashed
    // to root (all_squash + anonuid=0) -- that is F-7.5, not no_root_squash, so
    // suppress F-4.1 to avoid the wrong remediation. Only uid 0 specifically
    // being honoured (non-root retaining a non-zero identity, or the non-root
    // probe being denied entirely / unknown) is genuine no_root_squash.
    let all_uids_squashed_to_root = squash_anon_uid == Some(0);
    if file_uid == 0 && !all_uids_squashed_to_root {
        findings.push(make_finding(
            &FindingSpec {
                id: "F-4.1",
                title: "no_root_squash detected  --  uid=0 credentials not remapped",
                desc: "A file created with AUTH_SYS uid=0 is owned by root on the server. \
                       root_squash is disabled, granting the NFS client full root access \
                       (RFC 1813 S4.4, RFC 2623 S2.5).",
                evidence: &format!("probe_file owned by uid={file_uid}"),
                remediation: "Add root_squash to /etc/exports (it is the default; check for no_root_squash).",
                export: Some(export_path),
            },
            Severity::Critical,
        ));
    }
}

/// Probe squash configuration by creating a test file as uid=99999 (F-1.2 / F-7.5, needs --allow-write).
///
/// Creates a temporary file with a non-root arbitrary UID and inspects the
/// resulting ownership to detect `all_squash`, anonuid=0 (critical), and other
/// squash misconfiguration (RFC 1813 S4.4, RFC 2623 S2.5). Returns the observed
/// UID (the discriminator `check_no_root_squash` uses to avoid mislabeling
/// `all_squash+anonuid=0` as `no_root_squash`); `None` if the probe could not run.
///
/// Emits two findings:
///   - F-7.5 (Critical) when the forced UID lands as root (`all_squash+anonuid=0`);
///   - F-1.2 (High) when the server HONOURED the forged non-root UID, i.e. the
///     file is owned by uid=99999 -- `root_squash` only remaps uid 0, so any client
///     can impersonate the UID owning a file. This is the common positive result
///     the previous code computed but never reported.
///
/// A probe that could not run is recorded as not tested. A CREATE refused on
/// permission grounds still shows the caller was not acting as root, which
/// rules F-7.5 out; whether it acted as itself or as the anonymous user,
/// which is F-1.2's question, the refusal does not show.
async fn check_squash_config(nfs3: &Nfs3Client, dir_fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>) -> Option<u32> {
    const PROBE_UID: u32 = 99_999;
    let probe_client = nfs3.with_credential(Credential::Sys(AuthSys::with_groups(PROBE_UID, PROBE_UID, &[], nfs3.machinename())), PROBE_UID, PROBE_UID);

    let created = match probe_client.create_file(dir_fh, PROBE_NAME, sattr3::default()).await {
        Ok(created) => created,
        Err(e) => {
            let lost: &[&str] = if e.is_permission_denied() { &["F-1.2"] } else { &SQUASH_CHECKS };
            not_tested(untested, lost, Some(export_path), &format!("the test file could not be created as uid {PROBE_UID}: {e}"));
            return None;
        },
    };

    let observed_uid = probe_file_owner(nfs3, created.as_ref()).await;

    // Cleanup probe file before reporting.
    remove_probe_file(&probe_client, dir_fh, export_path).await;

    let uid = match observed_uid {
        Ok(uid) => uid,
        Err(why) => {
            not_tested(untested, &SQUASH_CHECKS, Some(export_path), &why);
            return None;
        },
    };
    let result = infer_squash_mode(uid, PROBE_UID);

    if result.root_squash_bypassed || uid == ANON_UID_ROOT {
        findings.push(make_finding(
            &FindingSpec {
                id: "F-7.5",
                title: "all_squash with anonuid=0  --  all clients effectively run as root",
                desc: "The export uses all_squash but anonuid=0, meaning every client request \
                       is remapped to root. This is worse than no_root_squash because no UID \
                       manipulation is needed (RFC 1813 S4.4, RFC 2623 S2.5).",
                evidence: &format!("probe_uid={PROBE_UID}, observed_uid={uid}, squash_mode={}", result.squash_mode),
                remediation: "Set anonuid to a non-privileged UID (e.g., 65534 for nobody) \
                              or remove all_squash.",
                export: Some(export_path),
            },
            Severity::Critical,
        ));
    } else if uid == PROBE_UID {
        // The forged non-root UID survived: the server trusted a credential it
        // cannot verify (RFC 2623 S2.2.1). root_squash only remaps uid 0
        // (RFC 1813 S4.4), so an attacker claiming the UID owning a file reads or
        // writes it with no Kerberos and no privileged port.
        findings.push(make_finding(
            &FindingSpec {
                id: "F-1.2",
                title: "Root squash bypass  --  forged non-root UID honoured by server",
                desc: "A file created with AUTH_SYS uid=99999 is owned by uid=99999 on the \
                       server: the forged non-root credential was trusted. root_squash only \
                       remaps uid 0 (RFC 1813 S4.4, RFC 2623 S2.5), so any client can \
                       impersonate the UID that owns a target file and read or write it.",
                evidence: &format!("probe_uid={PROBE_UID}, observed_uid={uid}, squash_mode={}", result.squash_mode),
                remediation: "Use sec=krb5p to authenticate credentials, or all_squash to \
                              collapse every client UID to an unprivileged anonymous account.",
                export: Some(export_path),
            },
            Severity::High,
        ));
    }

    Some(uid)
}

/// Infer the server's squash mode from the observed UID of a test file.
///
/// Per RFC 1813 S4.4 and `exports(5)`, the `anonuid` / `anongid` settings
/// control what ownership a squashed request gets:
/// - `ANON_UID_ROOT` (0): `anonuid=0`  --  critical, squash maps to root
/// - `ANON_UID_NOBODY` (65534): standard `all_squash` with nobody/nogroup
/// - `99999` (the probe UID): `no_all_squash`  --  server honours client uid
/// - Any other UID: custom `anonuid`
///
/// Returns a human-readable squash mode string and whether uid=0 was accepted.
pub(crate) fn infer_squash_mode(observed_uid: u32, probe_uid: u32) -> SquashProbeResult {
    let (squash_mode, root_squash_bypassed) = if observed_uid == probe_uid {
        ("no_all_squash (client UID honoured)".to_owned(), probe_uid == 0)
    } else if observed_uid == ANON_UID_ROOT {
        // anonuid=0: all writes land as root regardless of client request
        ("all_squash, anonuid=0 (critical)".to_owned(), true)
    } else if observed_uid == ANON_UID_NOBODY {
        // Standard all_squash: maps to nobody
        ("all_squash, anonuid=65534 (nobody)".to_owned(), false)
    } else {
        // Custom anonuid: still squashing but to a non-standard UID
        (format!("all_squash, anonuid={observed_uid} (custom)"), false)
    };
    SquashProbeResult {
        observed_uid,
        observed_gid: 65534, // gid unknown without a separate probe
        root_squash_bypassed,
        squash_mode,
        insecure_port: false,
    }
}

/// Run all per-export NFSv4 checks: SECINFO, per-path SECINFO, `SEC_LABEL`, xattrs,
/// LOOKUPP escape, cross-export lateral access.
///
/// Extracted from `analyze_export` to keep cognitive complexity below the threshold.
///
/// The checks are sent whatever the version list says. On a server that does
/// not speak NFSv4 (`v4_served` unset) they all fail for that one reason and
/// none of their findings applies, so nothing they record is kept.
async fn run_nfs4_export_checks(addr: SocketAddr, nfs_port: u16, export_path: &str, v4_served: bool, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) {
    let recorded_before = untested.len();
    // NFSv4 SECINFO check: verify auth methods from the NFSv4 perspective (F-3.4).
    check_nfs4_secinfo(addr, nfs_port, export_path, findings, untested, proxy, hostname, stealth, timeout).await;
    // NFSv4 per-path SECINFO: walk subdirectories and compare auth flavors to the root.
    check_nfs4_secinfo_per_path(addr, nfs_port, export_path, findings, untested, proxy, stealth, timeout).await;
    // NFSv4 FATTR4_SEC_LABEL: read SELinux labels via GETATTR.
    check_nfs4_sec_label(addr, nfs_port, export_path, findings, untested, proxy, stealth, timeout).await;
    // NFSv4 named attributes (xattrs) via OPENATTR + READDIR.
    check_nfs4_xattrs(addr, nfs_port, export_path, findings, untested, proxy, stealth, timeout).await;
    // NFSv4 LOOKUPP export escape (F-2.11).
    check_nfs4_lookupp_escape(addr, nfs_port, export_path, findings, untested, proxy, hostname, stealth, timeout).await;
    // NFSv4 cross-export lateral access via pseudo-root (F-2.12).
    check_nfs4_cross_export(addr, nfs_port, export_path, findings, untested, proxy, hostname, stealth, timeout).await;
    if !v4_served {
        untested.truncate(recorded_before);
    }
}

/// Emit findings for auth flavors discovered via SECINFO, `SECINFO_NO_NAME`, or
/// the `NFS4ERR_WRONGSEC` oracle (F-3.4, F-1.7, F-3.7, F-3.9).
///
/// `source` is the probe method name for the evidence string (e.g. "SECINFO",
/// "`SECINFO_NO_NAME`", "WRONGSEC oracle"). `entries` are the `SecInfoEntry`
/// items from the response (or synthetic entries for the WRONGSEC path).
fn emit_secinfo_findings(entries: &[nfs_v4::SecInfoEntry], source: &str, export_path: &str, findings: &mut Vec<Finding>) {
    let raw_flavors: Vec<u32> = entries.iter().map(|e| e.flavor).collect();

    // Build a human-readable summary including GSS service levels.
    let flavor_strs: Vec<String> = entries
        .iter()
        .map(|e| {
            if e.flavor == 6 {
                match e.gss_service {
                    Some(1) => "RPCSEC_GSS(krb5)".to_owned(),
                    Some(2) => "RPCSEC_GSS(krb5i)".to_owned(),
                    Some(3) => "RPCSEC_GSS(krb5p)".to_owned(),
                    _ => "RPCSEC_GSS".to_owned(),
                }
            } else {
                crate::proto::auth::flavor_name(e.flavor)
            }
        })
        .collect();
    let evidence_str = format!("{source} flavors=[{}]", flavor_strs.join(", "));

    // Kerberos: bare RPCSEC_GSS (6) or krb5 pseudo-flavors (390003-390005).
    let has_kerberos = raw_flavors.iter().any(|&f| f == 6 || (390_003..=390_005).contains(&f));
    let has_auth_sys = raw_flavors.contains(&1);

    if has_auth_sys && !has_kerberos {
        // The oracle tries AUTH_NONE and AUTH_SYS and nothing else: it shows
        // that AUTH_SYS is accepted, and nothing about RPCSEC_GSS.
        let what_was_seen = if source == WRONGSEC_ORACLE {
            format!("A LOOKUP into export {export_path} made with AUTH_SYS (flavor 1) succeeded. No flavor list could be read, so whether RPCSEC_GSS (flavor 6) is offered as well is not known.")
        } else {
            format!("NFSv4 {source} for export {export_path} returns AUTH_SYS (flavor 1) with no RPCSEC_GSS (flavor 6).")
        };
        findings.push(make_finding(
            &FindingSpec {
                id: "F-3.4",
                title: "NFSv4 export accepts AUTH_SYS with no Kerberos (TLS downgrade not enforced)",
                desc: &format!(
                    "{what_was_seen} An attacker can spoof arbitrary UID/GID \
                     credentials via NFSv4 COMPOUND without Kerberos. \
                     RFC 9289 S1: NFS-over-TLS and RPCSEC_GSS are opt-in and rarely deployed.",
                ),
                evidence: &evidence_str,
                remediation: "Configure `sec=krb5p` in /etc/exports to require Kerberos authentication.",
                export: Some(export_path),
            },
            Severity::High,
        ));
    } else if has_auth_sys && has_kerberos {
        findings.push(make_finding(
            &FindingSpec {
                id: "F-1.7",
                title: "NFSv4 SECINFO: mixed auth flavors allow RPCSEC_GSS downgrade to AUTH_SYS",
                desc: &format!(
                    "NFSv4 {source} for export {export_path} returns both AUTH_SYS and RPCSEC_GSS \
                     (Kerberos). An attacker can choose AUTH_SYS and bypass Kerberos entirely \
                     (RFC 2203 S5.2.1). Without integrity protection on the SECINFO call, a MITM \
                     can also strip the krb5 entries to force clients onto AUTH_SYS (RFC 7530 S19).",
                ),
                evidence: &evidence_str,
                remediation: "Remove AUTH_SYS from exports that require Kerberos authentication: \
                              use sec=krb5 (or krb5i/krb5p) exclusively in /etc/exports.",
                export: Some(export_path),
            },
            Severity::High,
        ));
    }

    // AUTH_DH (flavor 3).
    if raw_flavors.contains(&3) {
        findings.push(make_finding(
            &FindingSpec {
                id: "F-3.7",
                title: "NFSv4 SECINFO: AUTH_DH advertised (cryptographically broken)",
                desc: &format!(
                    "NFSv4 {source} for export {export_path} includes AUTH_DH (flavor 3), which \
                     uses 192-bit Diffie-Hellman / 56-bit DES. RFC 5531 S14: 'AUTH_DH [...] is \
                     considered obsolete and insecure; see [RFC2695].'",
                ),
                evidence: &evidence_str,
                remediation: "Remove AUTH_DH from the export's security configuration. Use \
                              sec=krb5p for authenticated and integrity-protected access.",
                export: Some(export_path),
            },
            Severity::Medium,
        ));
    }

    // AUTH_SHORT (flavor 2).
    if raw_flavors.contains(&2) {
        findings.push(make_finding(
            &FindingSpec {
                id: "F-3.9",
                title: "NFSv4 SECINFO: AUTH_SHORT session credentials advertised",
                desc: &format!(
                    "NFSv4 {source} for export {export_path} includes AUTH_SHORT (flavor 2). \
                     AUTH_SHORT opaque tokens captured from the wire can be replayed to \
                     impersonate the original client without knowing their UID/GID \
                     (RFC 1057 S9.2, RFC 5531 Appendix A).",
                ),
                evidence: &evidence_str,
                remediation: "AUTH_SHORT is a legacy optimization. Use sec=krb5p to eliminate \
                              replayable session credentials.",
                export: Some(export_path),
            },
            Severity::Low,
        ));
    }
}

/// Probe NFSv4 SECINFO for auth-flavor issues (F-3.4 AUTH_SYS-only, F-1.7 mixed).
///
/// SECINFO (RFC 7530 S16.31) returns the actual required auth methods per directory,
/// independent of the NFSv3 MOUNT auth flavor list.  AUTH_SYS-only NFSv4 means
/// an attacker can spoof arbitrary UID/GID credentials even when accessing via NFSv4
/// (F-3.4: TLS downgrade not enforced  --  RPCSEC_GSS not required).  Mixed
/// AUTH_SYS + Kerberos means the attacker can choose AUTH_SYS and bypass Kerberos
/// entirely (F-1.7, RFC 2203 S5.2.1).
///
/// Probes auth flavors via three methods in order of preference:
/// 1. SECINFO (op 33, v4.0)  --  returns flavors for a named child
/// 2. `SECINFO_NO_NAME` (op 52, v4.1)  --  fallback when SECINFO fails
/// 3. `NFS4ERR_WRONGSEC` oracle  --  last resort when both SECINFO ops fail
///
/// What ends without a flavor list is recorded as not tested: all four
/// findings when nothing was learned, and the three the oracle cannot show
/// when it is the oracle that answered.
async fn check_nfs4_secinfo(addr: SocketAddr, nfs_port: u16, export_path: &str, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) {
    use crate::proto::nfs4::compound::Nfs4DirectClient;
    use crate::proto::nfs4::types::{CompoundBuilder, ResOpData};
    use crate::proto::sideband::export_components;

    let nfs4_addr = SocketAddr::new(addr.ip(), nfs_port);
    let mut client = match connect_nfs4_anon(addr, nfs_port, proxy, stealth, timeout).await {
        Ok(client) => client,
        Err(why) => return not_tested(untested, &SECINFO_CHECKS, Some(export_path), &why),
    };

    let components = export_components(export_path);
    let Some((secinfo_name, parent)) = components.split_last() else {
        // root export: SECINFO on "/" is not meaningful
        return not_tested(untested, &SECINFO_CHECKS, Some(export_path), NFS4_ROOT_EXPORT);
    };

    // --- Attempt 1: SECINFO (op 33, v4.0) ---
    let mut b = CompoundBuilder::new().putrootfh();
    for &c in parent {
        b = b.lookup(c);
    }
    let ops = b.secinfo(secinfo_name).build();

    let mut res = match in_time(tokio::time::timeout(timeout, client.compound(ops.clone())).await, "SECINFO") {
        Ok(res) => res,
        Err(why) => return not_tested(untested, &SECINFO_CHECKS, Some(export_path), &why),
    };

    // The anonymous credential was turned away for its flavor before the
    // server got to the question: Linux knfsd checks the flavor against the
    // directory SECINFO is asked in, and AUTH_NONE is seldom allowed there.
    // A client that meets NFS4ERR_WRONGSEC tries the other flavors it has
    // (RFC 7530 S3.3.2 and S16.31.5); AUTH_SYS is the other one here. Without
    // this the export's flavors were never read on such a server, and the
    // oracle below stood in for them.
    if res.status == NFS4ERR_WRONGSEC
        && let Ok(mut sys_client) = connect_nfs4_root(addr, nfs_port, proxy, hostname, stealth, timeout).await
        && let Ok(sys_res) = in_time(tokio::time::timeout(timeout, sys_client.compound(ops)).await, "SECINFO")
    {
        res = sys_res;
    }

    if res.status == 0 {
        let entries = res.results.last().and_then(|op| if let ResOpData::SecFlavors(f) = &op.data { Some(f.as_slice()) } else { None });
        if let Some(entries) = entries {
            emit_secinfo_findings(entries, "SECINFO", export_path, findings);
            return;
        }
    }
    // Why SECINFO gave no list, for the record of what its stand-ins cannot show.
    let no_list = if res.status == 0 { "the SECINFO reply held no flavor list".to_owned() } else { format!("SECINFO failed: {}", res.nfs_status()) };

    // --- Attempt 2: SECINFO_NO_NAME (op 52, v4.1) ---
    // SECINFO failed (NFS4ERR_NOTSUPP, NFS4ERR_OP_ILLEGAL, NFS4ERR_WRONGSEC, or
    // path error on old v4.0 servers). Try SECINFO_NO_NAME which queries the
    // security policy on the current FH itself (RFC 5661 S18.45).
    // Requires minorversion=1 and a fresh connection (previous may be tainted).
    let connect_v41 = tokio::time::timeout(timeout, Nfs4DirectClient::connect_proxy(nfs4_addr, proxy)).await;
    let Ok(Ok(client_v41)) = connect_v41 else {
        // Connection failed; try WRONGSEC oracle as last resort.
        secinfo_last_resort(nfs4_addr, export_path, &components, &no_list, findings, untested, proxy, hostname, stealth, timeout).await;
        return;
    };
    let mut client_v41 = client_v41.with_stealth(stealth.clone());

    // style=0 = SECINFO_STYLE4_CURRENT_FH (RFC 5661 S18.45.3).
    let mut b = CompoundBuilder::new().putrootfh();
    for &c in &components {
        b = b.lookup(c);
    }
    let v41_ops = b.secinfo_no_name(0).build();

    let v41_result = tokio::time::timeout(timeout, client_v41.compound_v41(v41_ops)).await;
    if let Ok(Ok(v41_res)) = v41_result
        && v41_res.status == 0
    {
        let entries = v41_res.results.last().and_then(|op| if let ResOpData::SecFlavors(f) = &op.data { Some(f.as_slice()) } else { None });
        if let Some(entries) = entries {
            emit_secinfo_findings(entries, "SECINFO_NO_NAME", export_path, findings);
            return;
        }
    }

    // --- Attempt 3: NFS4ERR_WRONGSEC oracle ---
    // Both SECINFO and SECINFO_NO_NAME failed (e.g. permission denied on parent,
    // v4.0-only server rejecting v4.1 ops). Use the WRONGSEC error as a negative
    // auth flavor oracle: try each flavor and see which ones the server rejects.
    secinfo_last_resort(nfs4_addr, export_path, &components, &no_list, findings, untested, proxy, hostname, stealth, timeout).await;
}

/// The last resort of [`check_nfs4_secinfo`]: run the WRONGSEC oracle, then
/// record what it left open.
///
/// The oracle tries AUTH_NONE and AUTH_SYS and nothing else, so of the four
/// findings a flavor list feeds it can raise F-3.4 alone, and that only from
/// an AUTH_SYS probe that was answered. `no_list` is why there is no list.
async fn secinfo_last_resort(nfs4_addr: SocketAddr, export_path: &str, components: &[&str], no_list: &str, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) {
    if wrongsec_flavor_oracle(nfs4_addr, export_path, components, findings, proxy, hostname, stealth, timeout).await {
        not_tested(untested, &MOUNT_FLAVOR_CHECKS, Some(export_path), &format!("{no_list}, and the probe that stands in for it tries AUTH_NONE and AUTH_SYS only"));
    } else {
        not_tested(untested, &SECINFO_CHECKS, Some(export_path), &format!("{no_list}, and the AUTH_SYS probe that stands in for it got no answer"));
    }
}

/// `NFS4ERR_WRONGSEC` (RFC 7530 S13.1.6): the flavor of the request is not one
/// the server accepts for the object.
const NFS4ERR_WRONGSEC: u32 = 10016;

/// The name [`emit_secinfo_findings`] is given as its source when the flavors
/// come from [`wrongsec_flavor_oracle`] and not from a flavor list.
const WRONGSEC_ORACLE: &str = "WRONGSEC oracle";

/// What a LOOKUP into an export under one flavor shows about that flavor.
///
/// The server checks the flavor against the export when the LOOKUP reaches
/// it. `NFS4ERR_WRONGSEC` is that check failing and success is that check
/// passing. Any other status ended the COMPOUND somewhere else, on the way
/// there or for another reason (no such entry, no search permission on a
/// parent, the server's own trouble), and says nothing about the flavor.
const fn oracle_verdict(status: u32) -> Option<bool> {
    match status {
        0 => Some(true),
        NFS4ERR_WRONGSEC => Some(false),
        _ => None,
    }
}

/// Use `NFS4ERR_WRONGSEC` (status 10016) as a negative auth flavor oracle.
///
/// When SECINFO and `SECINFO_NO_NAME` both fail to return flavor lists, we can
/// still infer accepted auth flavors by connecting with each flavor's credential
/// and attempting PUTROOTFH + LOOKUP(export components): see
/// [`oracle_verdict`] for what each outcome shows.
///
/// Returns whether the AUTH_SYS probe reached a verdict. Without one the
/// oracle has shown nothing about F-3.4, the one finding it can raise.
async fn wrongsec_flavor_oracle(nfs4_addr: SocketAddr, export_path: &str, components: &[&str], findings: &mut Vec<Finding>, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) -> bool {
    use crate::proto::nfs4::compound::Nfs4DirectClient;
    use crate::proto::nfs4::types::CompoundBuilder;

    /// Auth flavors to probe: (`flavor_number`, uid, gid).
    /// AUTH_NONE (0) uses uid=0/gid=0 but connects with AUTH_NONE.
    /// AUTH_SYS (1) uses uid=0/gid=0 with AUTH_SYS credentials.
    const PROBE_FLAVORS: [(u32, u32, u32); 2] = [
        (0, 0, 0), // AUTH_NONE
        (1, 0, 0), // AUTH_SYS
    ];

    let mut accepted_flavors: Vec<u32> = Vec::new();
    let mut sys_answered = false;

    for &(flavor, uid, gid) in &PROBE_FLAVORS {
        // Connect with the appropriate auth credential for each flavor.
        let connect_result = if flavor == 0 {
            // AUTH_NONE: use the default anonymous connection.
            tokio::time::timeout(timeout, Nfs4DirectClient::connect_proxy(nfs4_addr, proxy)).await
        } else {
            // AUTH_SYS: connect with uid/gid credentials.
            tokio::time::timeout(timeout, Nfs4DirectClient::connect_with_auth_proxy(nfs4_addr, uid, gid, hostname, proxy)).await
        };
        let Ok(Ok(probe_client)) = connect_result else { continue };
        let mut probe_client = probe_client.with_stealth(stealth.clone());

        // Build PUTROOTFH + LOOKUP chain for the export path.
        let mut b = CompoundBuilder::new().putrootfh();
        for &c in components {
            b = b.lookup(c);
        }

        let probe_result = tokio::time::timeout(timeout, probe_client.compound(b.build())).await;
        let Ok(Ok(res)) = probe_result else { continue };
        let Some(accepted) = oracle_verdict(res.status) else { continue };
        sys_answered |= flavor == 1;
        if accepted {
            accepted_flavors.push(flavor);
        }
    }

    if accepted_flavors.is_empty() {
        return sys_answered;
    }

    // Build synthetic SecInfoEntry values from the accepted flavors so the
    // shared finding-emission logic can process them uniformly.
    let entries: Vec<nfs_v4::SecInfoEntry> = accepted_flavors.iter().map(|&f| nfs_v4::SecInfoEntry { flavor: f, gss_oid: None, gss_qop: None, gss_service: None }).collect();

    emit_secinfo_findings(&entries, WRONGSEC_ORACLE, export_path, findings);
    sys_answered
}

// --- NFSv4.1 pNFS topology probe ---

/// Probe NFSv4.1 `EXCHANGE_ID` for pNFS MDS capability, then attempt GETDEVICELIST.
///
/// `EXCHANGE_ID` (RFC 5661 S18.35) returns server capability flags. When the server
/// advertises pNFS MDS role, GETDEVICELIST enumerates data-server device IDs, which
/// reveals the pNFS topology (data-server addresses the attacker may also reach).
///
/// A server that has no NFSv4.1, or is no pNFS metadata server, has answered.
/// On one that speaks NFSv4 (`v4_served`), an `EXCHANGE_ID` that got no answer
/// is recorded as not tested; on one that does not, F-3.5 does not apply.
async fn probe_pnfs_topology(addr: SocketAddr, nfs_port: u16, v4_served: bool, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>, proxy: Option<&str>, stealth: &StealthConfig, timeout: std::time::Duration) {
    use crate::proto::nfs4::types::{CompoundBuilder, ResOpData};

    /// `EXCHGID4_FLAG_USE_PNFS_MDS` (RFC 5661 S18.35.3, bit 17 = `0x0002_0000`).
    const EXCHGID4_FLAG_USE_PNFS_MDS: u32 = 0x0002_0000;

    let mut gap = |why: String| {
        if v4_served {
            untested.push(Untested::host("F-3.5", why));
        }
    };

    let mut client = match connect_nfs4_anon(addr, nfs_port, proxy, stealth, timeout).await {
        Ok(client) => client,
        Err(why) => return gap(why),
    };

    // Step 1: EXCHANGE_ID to check v4.1 support and pNFS MDS flag.
    let eid_ops = CompoundBuilder::new().exchange_id(crate::proto::nfs4::PROBE_CLIENT_OWNER, crate::proto::nfs4::PROBE_CLIENT_VERIFIER).build();
    let eid_res = match in_time(tokio::time::timeout(timeout, client.compound_v41(eid_ops)).await, "EXCHANGE_ID") {
        Ok(res) => res,
        Err(why) => return gap(why),
    };
    if eid_res.status != 0 {
        // v4.1 not supported or EXCHANGE_ID rejected: the answer, unless the
        // status reports trouble of the server's own.
        if eid_res.nfs_status().is_transient() {
            gap(format!("EXCHANGE_ID failed: {}", eid_res.nfs_status()));
        }
        return;
    }

    let server_flags = match eid_res.results.first().map(|op| &op.data) {
        Some(ResOpData::ExchangeId { flags, .. }) => *flags,
        _ => return gap("the EXCHANGE_ID reply held no EXCHANGE_ID result".to_owned()),
    };

    let is_mds = (server_flags & EXCHGID4_FLAG_USE_PNFS_MDS) != 0;
    if !is_mds {
        return; // not a pNFS metadata server
    }

    // Step 2: GETDEVICELIST to enumerate pNFS data-server device IDs.
    // LAYOUT4_NFSV4_1_FILES (RFC 5661 S13.1).
    let gdl_ops = CompoundBuilder::new().putrootfh().getdevicelist(nfs_v4::LayoutType4::NfsV41Files).build();
    let gdl_res = tokio::time::timeout(timeout, client.compound_v41(gdl_ops)).await;
    let (device_count, device_ids_hex): (usize, Vec<String>) = match gdl_res {
        Ok(Ok(ref res)) if res.status == 0 => match res.results.get(1).map(|op| &op.data) {
            Some(ResOpData::GetDeviceList { deviceid_list, .. }) => {
                let hex: Vec<String> = deviceid_list
                    .iter()
                    .map(|id| {
                        id.iter().fold(String::with_capacity(32), |mut s, b| {
                            use std::fmt::Write;
                            let _ = write!(s, "{b:02x}");
                            s
                        })
                    })
                    .collect();
                (deviceid_list.len(), hex)
            },
            _ => (0, Vec::new()),
        },
        _ => (0, Vec::new()),
    };

    findings.push(make_finding(
        &FindingSpec {
            id: "F-3.5",
            title: "pNFS metadata server detected  --  data-server topology exposed",
            desc: "The server's EXCHANGE_ID flags indicate pNFS metadata server (MDS) capability \
                   (RFC 5661 S18.35). GETDEVICELIST reveals the topology of pNFS data servers, \
                   which may be on separate networks or lack equivalent access controls.",
            evidence: &format!("server_flags={server_flags:#010x}, pNFS_MDS=true, device_count={device_count}, device_ids={device_ids_hex:?}"),
            remediation: "Ensure pNFS data servers have equivalent network access controls \
                          and authentication requirements as the metadata server.",
            export: None,
        },
        Severity::Info,
    ));
}

// --- NFSv4 per-path SECINFO probing ---

/// Walk subdirectories 1 level deep and compare per-path auth flavors to the export root.
///
/// When the auth flavors differ between the export root and a subdirectory, the
/// export has mixed security zones: some paths may accept weaker auth (e.g., AUTH_SYS)
/// while others require krb5. This inconsistency is a downgrade attack vector
/// (RFC 7530 S19: without integrity protection on SECINFO, a MITM can strip the
/// stronger entries).
///
/// The comparison needs the root's flavor list and each entry's, so every
/// call that fails, refusals included, leaves it open: recorded as not
/// tested when no mismatch was found.
async fn check_nfs4_secinfo_per_path(addr: SocketAddr, nfs_port: u16, export_path: &str, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>, proxy: Option<&str>, stealth: &StealthConfig, timeout: std::time::Duration) {
    use crate::proto::nfs4::types::{CompoundBuilder, ResOpData};

    /// Entries of the export root whose flavors are compared with the root's.
    const MAX_COMPARED: usize = 20;

    let mut gap = |why: &str| not_tested(untested, &["F-3.6"], Some(export_path), why);

    let mut client = match connect_nfs4_anon(addr, nfs_port, proxy, stealth, timeout).await {
        Ok(client) => client,
        Err(why) => return gap(&why),
    };

    // Step 1: Get SECINFO on the export root to establish the baseline.
    let components: Vec<&str> = export_path.trim_start_matches('/').split('/').filter(|c| !c.is_empty()).collect();
    let Some((&secinfo_name, parent)) = components.split_last() else {
        // root export: per-path comparison not meaningful
        return gap(NFS4_ROOT_EXPORT);
    };

    let mut b = CompoundBuilder::new().putrootfh();
    for &c in parent {
        b = b.lookup(c);
    }
    let root_ops = b.secinfo(secinfo_name).build();

    let root_res = match in_time(tokio::time::timeout(timeout, client.compound(root_ops)).await, "SECINFO") {
        Ok(res) => res,
        Err(why) => return gap(&why),
    };
    if root_res.status != 0 {
        return gap(&format!("SECINFO failed: {}", root_res.nfs_status()));
    }
    let root_flavors: Vec<u32> = match root_res.results.last().map(|op| &op.data) {
        Some(ResOpData::SecFlavors(entries)) => entries.iter().map(nfs_v4::SecInfoEntry::flavor).collect(),
        _ => return gap("the SECINFO reply held no flavor list"),
    };

    // Step 2: READDIR on the export root to list subdirectories (1 level deep).
    // Reconnect because the SECINFO consumed the current FH state.
    let mut client2 = match connect_nfs4_anon(addr, nfs_port, proxy, stealth, timeout).await {
        Ok(client) => client,
        Err(why) => return gap(&why),
    };

    let export_fh = match tokio::time::timeout(timeout, client2.lookup_fh(&components)).await {
        Ok(Ok(fh)) => fh,
        Ok(Err(e)) => return gap(&format!("{NFS4_LOOKUP_FAILED}: {}", causes(&e))),
        Err(_) => return gap(&format!("{NFS4_LOOKUP_FAILED}: no answer in time")),
    };
    let subdirs = match in_time(tokio::time::timeout(timeout, client2.list_dir(&export_fh)).await, "listing the export root over NFSv4") {
        Ok(names) => names,
        Err(why) => return gap(&why),
    };

    // Step 3: SECINFO on each subdirectory, compare to root.
    let mut mismatches: Vec<(String, Vec<u32>)> = Vec::new();
    // Entries whose flavors could not be read.
    let mut unread = 0usize;
    // Cap the number of subdirectories to probe (avoid hammering large dirs).
    for subdir_name in subdirs.iter().take(MAX_COMPARED) {
        // SECINFO requires the parent FH as current + the child name.
        let sub_ops = CompoundBuilder::new().putfh(export_fh.clone()).secinfo(subdir_name).build();
        let sub_result = tokio::time::timeout(timeout, client2.compound(sub_ops)).await;
        let sub_flavors: Option<Vec<u32>> = match sub_result {
            Ok(Ok(sub_res)) if sub_res.status == 0 => match sub_res.results.last().map(|op| &op.data) {
                Some(ResOpData::SecFlavors(entries)) => Some(entries.iter().map(nfs_v4::SecInfoEntry::flavor).collect()),
                _ => None,
            },
            _ => None,
        };
        let Some(sub_flavors) = sub_flavors else {
            unread += 1;
            continue;
        };
        // Normalize and compare: sort both so order differences don't trigger.
        let mut root_sorted = root_flavors.clone();
        let mut sub_sorted = sub_flavors.clone();
        root_sorted.sort_unstable();
        sub_sorted.sort_unstable();
        if root_sorted != sub_sorted {
            mismatches.push((subdir_name.clone(), sub_flavors));
        }
    }

    if mismatches.is_empty() {
        if unread > 0 {
            gap(&format!("SECINFO failed for {unread} of the entries of the export root that were compared"));
        }
        if subdirs.len() > MAX_COMPARED {
            gap(&format!("only the first {MAX_COMPARED} entries of the export root were compared"));
        }
        return;
    }

    let mismatch_detail: Vec<String> = mismatches.iter().map(|(name, flavors)| format!("{name}={flavors:?}")).collect();
    findings.push(make_finding(
        &FindingSpec {
            id: "F-3.6",
            title: "Mixed security zones  --  per-path auth flavors differ from export root",
            desc: &format!(
                "NFSv4 SECINFO probing reveals that subdirectories of {export_path} accept \
                 different auth flavors than the export root. An attacker may bypass stronger \
                 authentication on the root by directly accessing a subdirectory that accepts \
                 weaker auth (e.g., AUTH_SYS vs krb5). SECINFO responses lack integrity \
                 protection unless the initial connection uses RPCSEC_GSS (RFC 7530 S19).",
            ),
            evidence: &format!("root_flavors={root_flavors:?}, mismatched_subdirs=[{detail}]", detail = mismatch_detail.join(", ")),
            remediation: "Apply uniform sec= settings across the entire export tree. \
                          Use sec=krb5p at the export level rather than per-subdirectory overrides.",
            export: Some(export_path),
        },
        Severity::Medium,
    ));
}

// --- NFSv4 FATTR4_SEC_LABEL probe ---

/// Probe the export root for `FATTR4_SEC_LABEL` (SELinux labels, RFC 7862 S12.2.4).
///
/// If the server supports labeled NFS, the security label attribute carries the
/// MAC label (e.g., "`system_u:object_r:nfs_t:s0`") for each file. The presence
/// of labels is security-relevant: it reveals the SELinux policy structure and
/// whether labeled NFS is active.
///
/// A reply without the attribute, or a GETATTR the server refuses, is the
/// answer: no label is exposed. A COMPOUND that got no reply, or that failed
/// before it reached the export, is recorded as not tested.
async fn check_nfs4_sec_label(addr: SocketAddr, nfs_port: u16, export_path: &str, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>, proxy: Option<&str>, stealth: &StealthConfig, timeout: std::time::Duration) {
    use crate::proto::nfs4::types::{AttrRequest, CompoundBuilder, ResOpData};

    let mut gap = |why: &str| not_tested(untested, &["F-4.5"], Some(export_path), why);

    let mut client = match connect_nfs4_anon(addr, nfs_port, proxy, stealth, timeout).await {
        Ok(client) => client,
        Err(why) => return gap(&why),
    };

    // Build LOOKUP chain to reach the export directory, then GETATTR with sec_label.
    let components: Vec<&str> = export_path.trim_start_matches('/').split('/').filter(|c| !c.is_empty()).collect();
    let mut b = CompoundBuilder::new().putrootfh();
    for &c in &components {
        b = b.lookup(c);
    }
    let ops = b.getattr(AttrRequest::sec_label()).build();
    let sent = ops.len();

    let res = match in_time(tokio::time::timeout(timeout, client.compound(ops)).await, "GETATTR of the security label") {
        Ok(res) => res,
        Err(why) => return gap(&why),
    };
    if res.status != 0 {
        // The one GETATTR at the end puts the question.
        if let Some(why) = nfs4_no_answer(&res, sent, 1) {
            gap(&why);
        }
        return;
    }

    // The GETATTR result is the last op in the compound.
    let sec_label = match res.results.last().map(|op| &op.data) {
        Some(ResOpData::Getattr(attrs)) => attrs.sec_label.as_ref(),
        _ => return gap("the reply held no GETATTR result"),
    };

    let Some(label) = sec_label else { return };

    let label_text = String::from_utf8_lossy(&label.label);
    findings.push(make_finding(
        &FindingSpec {
            id: "F-4.5",
            title: "SELinux security label exposed via NFSv4 FATTR4_SEC_LABEL",
            desc: &format!(
                "The export root at {export_path} carries a SELinux security label \
                 (FATTR4_SEC_LABEL, RFC 7862 S12.2.4). This reveals the server's \
                 SELinux policy structure and confirms labeled NFS is active.",
            ),
            evidence: &format!("lfs={}, pi={}, label=\"{label_text}\"", label.lfs, label.pi),
            remediation: "Review whether exposing SELinux labels to NFS clients is \
                          intended. Consider restricting FATTR4_SEC_LABEL if label \
                          information leakage is a concern.",
            export: Some(export_path),
        },
        Severity::Info,
    ));
}

// --- NFSv4 named attributes / xattrs probe ---

/// Probe for NFSv4 named attributes via OPENATTR + READDIR on the export root.
///
/// OPENATTR (op 19, RFC 7530 S16.17) opens the named attribute directory
/// associated with a file or directory. Named attributes can carry metadata
/// like POSIX ACLs, SELinux labels, and custom xattrs. Their presence reveals
/// what extended metadata the server stores and exposes.
///
/// A server that does not support named attributes (`NFS4ERR_NOTSUPP`), has
/// none on the export root (`NFS4ERR_NOENT`), or refuses to open or list
/// them has answered. A COMPOUND that got no reply, or that failed before it
/// reached the export, is recorded as not tested.
async fn check_nfs4_xattrs(addr: SocketAddr, nfs_port: u16, export_path: &str, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>, proxy: Option<&str>, stealth: &StealthConfig, timeout: std::time::Duration) {
    use crate::proto::nfs4::types::{AttrRequest, CompoundBuilder, ResOpData};

    let mut gap = |why: &str| not_tested(untested, &["F-5.13"], Some(export_path), why);

    let mut client = match connect_nfs4_anon(addr, nfs_port, proxy, stealth, timeout).await {
        Ok(client) => client,
        Err(why) => return gap(&why),
    };

    // Navigate to the export directory, then OPENATTR(create=false) + READDIR.
    let components: Vec<&str> = export_path.trim_start_matches('/').split('/').filter(|c| !c.is_empty()).collect();
    let mut b = CompoundBuilder::new().putrootfh();
    for &c in &components {
        b = b.lookup(c);
    }
    // OPENATTR changes the current FH to the named attribute directory.
    // READDIR on the named attribute directory to list xattr names.
    let ops = b.openattr(false).readdir(0, [0; 8], 4096, 65536, AttrRequest::empty()).build();
    let sent = ops.len();

    let res = match in_time(tokio::time::timeout(timeout, client.compound(ops)).await, "OPENATTR") {
        Ok(res) => res,
        Err(why) => return gap(&why),
    };
    // If OPENATTR failed (NFS4ERR_NOTSUPP=10004, NFS4ERR_NOENT=2), the compound
    // stops before READDIR. Check the overall status and OPENATTR op status.
    if res.status != 0 {
        // OPENATTR and READDIR, the last two operations, put the question.
        if let Some(why) = nfs4_no_answer(&res, sent, 2) {
            gap(&why);
        }
        return;
    }

    // The READDIR result is the last successful op.
    let xattr_names: Vec<String> = match res.results.last().map(|op| &op.data) {
        Some(ResOpData::Readdir { entries, .. }) => entries.iter().map(|e| String::from_utf8_lossy(&e.name).into_owned()).filter(|n| n != "." && n != "..").collect(),
        _ => return gap("the reply held no READDIR result"),
    };

    if xattr_names.is_empty() {
        return;
    }

    // Flag security-relevant xattrs: POSIX ACLs, SELinux, capabilities.
    let security_xattrs: Vec<&str> = xattr_names.iter().filter(|n| n.starts_with("system.posix_acl") || n.starts_with("security.") || n.starts_with("trusted.") || *n == "system.nfs4_acl").map(String::as_str).collect();

    let severity = if security_xattrs.is_empty() { Severity::Info } else { Severity::Low };

    findings.push(make_finding(
        &FindingSpec {
            id: "F-5.13",
            title: "NFSv4 named attributes (xattrs) exposed on export root",
            desc: &format!(
                "OPENATTR + READDIR on the export root at {export_path} reveals named \
                 attributes. These may carry sensitive metadata: POSIX ACLs \
                 (system.posix_acl_access), SELinux labels (security.selinux), file \
                 capabilities (security.capability), or application-specific data.",
            ),
            evidence: &format!("xattr_names={xattr_names:?}, security_relevant={security_xattrs:?}"),
            remediation: "Review which named attributes are exposed and whether their contents \
                          leak sensitive metadata. Consider restricting xattr access via export options.",
            export: Some(export_path),
        },
        severity,
    ));
}

/// The F-1.8 finding: the server refused an AUTH_SYS GETATTR on a handle
/// MOUNT gave with `AUTH_TOOWEAK`.
fn auth_tooweak_finding(export_path: &str) -> Finding {
    make_finding(
        &FindingSpec {
            id: "F-1.8",
            title: "NFS operations reject AUTH_SYS (Kerberos enforced at NFS layer)",
            desc: "MOUNT accepted AUTH_SYS and returned a valid handle, but the NFS \
                       server rejected a GETATTR with AUTH_TOOWEAK (RFC 5531 S9). The \
                       server enforces stronger authentication (Kerberos) at the NFS \
                       operation level even though MOUNT does not. AUTH_SYS attacks \
                       (F-1.1 through F-1.7) will fail against this export.",
            evidence: &format!("GETATTR on {export_path} returned AUTH_TOOWEAK"),
            remediation: "Positive security indicator. Consider also requiring \
                              Kerberos for MOUNT (sec=krb5 on the export) to prevent \
                              handle disclosure via AUTH_SYS MNT.",
            export: Some(export_path),
        },
        Severity::Info,
    )
}

// --- AUTH_TOOWEAK oracle (RFC 5531 S9) ---

/// Probe whether the server enforces stronger auth than AUTH_SYS at the NFS
/// operation level.
///
/// MOUNT may accept AUTH_SYS (returning a handle and `auth_flavors`) while the
/// NFS server rejects AUTH_SYS operations with `AUTH_TOOWEAK` (RFC 5531 S9).
/// This catches the case where Kerberos is enforced for NFS operations but not
/// for MOUNT, which is common in mixed environments.
///
/// Any reply shows what the server made of the credential, an NFS status or
/// an RPC-level refusal included. Only a GETATTR with no reply to go by
/// leaves the question open, and is recorded as not tested.
async fn check_auth_tooweak(nfs3: &Nfs3Client, root_fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>) {
    let Err(fault) = nfs3.attrs(root_fh).await else { return };
    if crate::cli::probe::refused_as_too_weak(&fault) {
        findings.push(auth_tooweak_finding(export_path));
    } else if let Nfs3Fault::Rpc(e) = &fault
        && !rpc_refused(e)
    {
        untested.push(Untested::new("F-1.8", export_path, format!("GETATTR with AUTH_SYS failed: {e}")));
    }
}

// --- AUTH_NONE metadata leak (RFC 2623 S2.3.2) ---

/// Check whether the server allows unauthenticated GETATTR on the export root.
///
/// Some servers permit AUTH_NONE for GETATTR/FSINFO at mount time to support
/// automounters that lack Kerberos credentials (RFC 2623 S2.3.2). If GETATTR
/// with AUTH_NONE returns file attributes, metadata (uid, gid, mode, size,
/// timestamps) is leaked to any unauthenticated client.
///
/// A server that turns the call down has answered. A connection that could
/// not be made, to a port the export's handle has just been used on, and a
/// GETATTR that got no such answer are recorded as not tested.
async fn check_auth_none_leak(addr: SocketAddr, nfs_port: u16, root_fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>, proxy: Option<&str>, stealth: &StealthConfig, timeout: std::time::Duration) {
    use onc_rpc_client::transport::direct::DirectTransport;
    use onc_rpc_client::transport::tokio::TokioIo;

    stealth.wait().await;

    let nfs_addr = SocketAddr::new(addr.ip(), nfs_port);

    let stream = match in_time(tokio::time::timeout(timeout, connect_tcp(nfs_addr, proxy)).await, "the connection for the AUTH_NONE GETATTR") {
        Ok(stream) => stream,
        Err(why) => return not_tested(untested, &["F-5.8"], Some(export_path), &why),
    };

    // DirectTransport defaults to AUTH_NONE.
    let transport = DirectTransport::new(TokioIo::new(stream));
    let client = nfs_v3::Nfs3Client::new(transport);

    let attrs = match client.attrs(root_fh).await {
        Ok(attrs) => attrs,
        Err(e) => {
            untested.extend(v3_no_answer(&e).map(|why| Untested::new("F-5.8", export_path, format!("GETATTR with AUTH_NONE failed: {why}"))));
            return;
        },
    };
    findings.push(make_finding(
        &FindingSpec {
            id: "F-5.8",
            title: "Export root attributes leaked via AUTH_NONE",
            desc: "The server returned file attributes for the export root handle using \
                   AUTH_NONE (no credentials). RFC 2623 S2.3.2 permits this for automounter \
                   support, but it leaks metadata (uid, gid, mode, size, timestamps) to \
                   any unauthenticated client who possesses a valid file handle.",
            evidence: &format!("AUTH_NONE GETATTR: uid={}, gid={}, mode={:#o}, size={}", attrs.uid, attrs.gid, attrs.mode, attrs.size),
            remediation: "Restrict AUTH_NONE access. Configure sec=krb5 or sec=sys \
                          to require authentication for all NFS operations.",
            export: Some(export_path),
        },
        Severity::Low,
    ));
}

// --- AUTH_TLS STARTTLS probe (RFC 9289 S4.1) ---

/// Probe whether the NFS server supports RPC-with-TLS (RFC 9289).
///
/// Sends a NULL RPC with an empty AUTH_TLS (flavor 7) credential and an empty
/// AUTH_NONE verifier. If the server responds with `MSG_ACCEPTED` and an AUTH_NONE
/// reply verifier holding "STARTTLS", TLS is available and F-3.8 is reported;
/// `check_plaintext_transport` does not use the result.
///
/// A probe that got no reply to judge by is recorded as not tested, on a
/// host where an NFS version was found (`nfs_served`); on any other there is
/// no NFS service to have TLS.
async fn check_auth_tls(addr: SocketAddr, nfs_port: u16, nfs_served: bool, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>, proxy: Option<&str>, stealth: &StealthConfig, timeout: std::time::Duration) {
    use onc_rpc_client::RpcClient;
    use onc_rpc_client::rpc::{auth_flavor, opaque_auth};
    use onc_rpc_client::transport::tokio::TokioIo;

    let mut gap = |why: String| {
        if nfs_served {
            untested.push(Untested::host("F-3.8", why));
        }
    };

    stealth.wait().await;

    let nfs_addr = SocketAddr::new(addr.ip(), nfs_port);

    let stream = match in_time(tokio::time::timeout(timeout, connect_tcp(nfs_addr, proxy)).await, "the connection for the AUTH_TLS probe") {
        Ok(stream) => stream,
        Err(why) => return gap(why),
    };

    // RFC 9289 sec. 4.1: a NULL call whose credential is AUTH_TLS with an
    // empty body, and whose verifier is an empty AUTH_NONE. A server that
    // supports RPC-with-TLS answers MSG_ACCEPTED with an AUTH_NONE reply
    // verifier whose body is the 8-byte token "STARTTLS". Any other answer,
    // including a plain accepted NULL, means it does not.
    let cred = opaque_auth { flavor: auth_flavor::AUTH_TLS, body: Opaque::borrowed(&[]) };
    let mut client = RpcClient::new_with_auth(TokioIo::new(stream), cred, opaque_auth::default());
    let outcome: Result<Result<onc_xdr::Void, _>, _> = tokio::time::timeout(timeout, client.call(100_003, 3, 0, &onc_xdr::Void)).await;
    let turned_down = match outcome {
        Ok(Ok(_)) => None,
        // A reply that is not MSG_ACCEPTED is a server without RPC-with-TLS
        // (same section); one that does not know the flavor rejects the
        // credential.
        Ok(Err(RpcError::Auth(_) | RpcError::RpcMismatch { .. })) => return,
        // An accepted reply carries the token "even if the Reply's
        // accept_stat is not SUCCESS" (same section). The probe is an NFSv3
        // NULL, which a server that speaks NFSv4 alone turns down for its
        // version, and that reply still answers the question.
        Ok(Err(e @ (RpcError::ProgUnavail | RpcError::ProgMismatch { .. } | RpcError::ProcUnavail | RpcError::GarbageArgs | RpcError::SystemErr))) => Some(e.to_string()),
        Ok(Err(e)) => return gap(format!("the AUTH_TLS probe, an NFSv3 NULL call, failed: {e}")),
        Err(_) => return gap("the AUTH_TLS probe got no answer in time".to_owned()),
    };
    if !is_starttls(client.reply_verf.as_ref()) {
        return;
    }
    let evidence = turned_down.map_or_else(|| "AUTH_TLS NULL accepted with the STARTTLS reply verifier".to_owned(), |why| format!("AUTH_TLS NULL answered with the STARTTLS reply verifier (the NFSv3 NULL itself was turned down: {why})"));

    findings.push(make_finding(
        &FindingSpec {
            id: "F-3.8",
            title: "RPC-with-TLS supported (RFC 9289)",
            desc: "The server answered an AUTH_TLS NULL probe with the STARTTLS \
                   verifier, so RPC-with-TLS is available for transport encryption. \
                   Note: TLS encrypts the wire but AUTH_SYS inside TLS still allows \
                   credential forging (RFC 9289 S6.3). Mutual TLS authentication is \
                   RECOMMENDED but not required.",
            evidence: &evidence,
            remediation: "Enable mutual TLS authentication to bind client identity \
                          to the TLS certificate. Use RPCSEC_GSS(krb5p) for full \
                          user-level authentication.",
            export: None,
        },
        Severity::Info,
    ));
}

// --- PATHCONF fingerprint and security checks ---

/// Probe PATHCONF for case-insensitive filesystem and unrestricted chown.
///
/// `case_insensitive = true` is a strong Windows NFS / NetApp NTFS fingerprint.
/// `chown_restricted = false` means any user can change file ownership, enabling
/// ownership hijacking attacks.
///
/// The check asks what the export's properties are, so a PATHCONF the server
/// refuses leaves them as unknown as one that got no reply: both are
/// recorded as not tested.
async fn check_pathconf(nfs3: &Nfs3Client, root_fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>) {
    let args = PATHCONF3args { object: root_fh.to_nfs_fh3() };
    let ok = match nfs3.pathconf(&args).await {
        Ok(Nfs3Result::Ok(ok)) => ok,
        Ok(Nfs3Result::Err((status, _))) => return not_tested(untested, &["F-5.7", "F-4.6"], Some(export_path), &format!("PATHCONF failed: {}", v3_status(status))),
        Ok(_) => return not_tested(untested, &["F-5.7", "F-4.6"], Some(export_path), "the PATHCONF reply had a shape this client does not know"),
        Err(e) => return not_tested(untested, &["F-5.7", "F-4.6"], Some(export_path), &format!("PATHCONF failed: {e}")),
    };

    if ok.case_insensitive {
        findings.push(make_finding(
            &FindingSpec {
                id: "F-5.7",
                title: "Case-insensitive filesystem (Windows NFS / NTFS fingerprint)",
                desc: "PATHCONF reports case_insensitive=true. This indicates a Windows NFS \
                       server or NetApp NTFS volume. Case-insensitive lookups enable filename \
                       collision attacks: creating 'SHADOW' alongside '/etc/shadow' or exploiting \
                       case-variant names to bypass path-based access controls (RFC 7530 S12).",
                evidence: &format!("case_insensitive=true, case_preserving={}", ok.case_preserving),
                remediation: "Awareness only. Case-insensitive filesystems cannot be changed \
                              to case-sensitive without reformatting.",
                export: Some(export_path),
            },
            Severity::Low,
        ));
    }

    if !ok.chown_restricted {
        findings.push(make_finding(
            &FindingSpec {
                id: "F-4.6",
                title: "Unrestricted chown (any user can change file ownership)",
                desc: "PATHCONF reports chown_restricted=false. Non-root users can change file \
                       ownership via SETATTR, enabling ownership hijacking: an attacker writes a \
                       file, then chowns it to root to create a SUID binary. Most UNIX systems \
                       restrict chown to root (_POSIX_CHOWN_RESTRICTED), but some NFS servers or \
                       older systems do not enforce this.",
                evidence: "chown_restricted=false",
                remediation: "Enable _POSIX_CHOWN_RESTRICTED on the exported filesystem. \
                              On Linux, this is the default and cannot be disabled per-export.",
                export: Some(export_path),
            },
            Severity::High,
        ));
    }
}

// --- NFSv4.1 EXCHANGE_ID fingerprinting ---

/// Probe the server's NFSv4.1 `EXCHANGE_ID` to extract the implementation identity.
///
/// `EXCHANGE_ID` (op 42, RFC 5661 S18.35) is a v4.1 operation that returns the
/// server's vendor string, build date, capability flags, and state protection
/// policy. This is the most authoritative fingerprint available -- it comes
/// directly from the NFS server's self-reported identity rather than behavioral
/// inference.
///
/// Uses a raw `DirectTransport` to the NFS port with AUTH_NONE (same approach as
/// `check_webnfs_public_handle`), building a minorversion=1 COMPOUND since the
/// library `compound()` helpers hardcode minorversion=0.
///
/// Returns `None` when the server does not support NFSv4.1 (`NFS4ERR_MINOR_VERS_MISMATCH`,
/// `NFS4ERR_OP_ILLEGAL`, or connection failure).
async fn probe_exchange_id(addr: SocketAddr, nfs_port: u16, proxy: Option<&str>, stealth: &StealthConfig, timeout: std::time::Duration) -> Option<String> {
    use onc_rpc_client::RpcTransport as _;
    use onc_rpc_client::transport::direct::DirectTransport;
    use onc_rpc_client::transport::tokio::TokioIo;

    use crate::proto::nfs4::types::{CompoundArgs, CompoundBuilder, CompoundRes, NFS4_PROC_COMPOUND, NFS4_PROGRAM, NFS4_VERSION, ResOpData};

    // eia_flags / eir_flags (RFC 5661 S18.35.1):
    //   0x0000_0001 = EXCHGID4_FLAG_SUPP_MOVED_REFER
    //   0x0000_0002 = EXCHGID4_FLAG_SUPP_MOVED_MIGR
    //   0x0000_0100 = EXCHGID4_FLAG_BIND_PRINC_STATEID
    //   0x0001_0000 = EXCHGID4_FLAG_USE_NON_PNFS
    //   0x0002_0000 = EXCHGID4_FLAG_USE_PNFS_MDS
    //   0x0004_0000 = EXCHGID4_FLAG_USE_PNFS_DS
    const EXCHGID4_FLAG_USE_PNFS_MDS: u32 = 0x0002_0000;
    const EXCHGID4_FLAG_USE_PNFS_DS: u32 = 0x0004_0000;

    stealth.wait().await;

    let nfs4_addr = SocketAddr::new(addr.ip(), nfs_port);

    let Ok(Ok(stream)) = tokio::time::timeout(timeout, connect_tcp(nfs4_addr, proxy)).await else { return None };

    let null_auth = onc_rpc_client::rpc::opaque_auth::default();
    let transport = DirectTransport::with_auth(TokioIo::new(stream), null_auth.clone(), null_auth);

    // Build a minorversion=1 COMPOUND with just EXCHANGE_ID.
    let ops = CompoundBuilder::new().exchange_id(crate::proto::nfs4::PROBE_CLIENT_OWNER, crate::proto::nfs4::PROBE_CLIENT_VERIFIER).build();
    let args = CompoundArgs { tag: String::new(), minorversion: 1, ops };

    let result = tokio::time::timeout(timeout, transport.call::<CompoundArgs, CompoundRes>(NFS4_PROGRAM, NFS4_VERSION, NFS4_PROC_COMPOUND, &args)).await;
    let Ok(Ok(res)) = result else {
        tracing::debug!("EXCHANGE_ID probe failed (server may not support NFSv4.1)");
        return None;
    };

    // Non-zero top-level status means the server rejected the COMPOUND
    // (e.g. NFS4ERR_MINOR_VERS_MISMATCH for v4.0-only servers).
    if res.status != 0 {
        tracing::debug!("EXCHANGE_ID COMPOUND rejected: status={}", res.status);
        return None;
    }

    let op = res.results.first()?;
    let ResOpData::ExchangeId { flags, impl_id, .. } = &op.data else {
        return None;
    };

    let is_pnfs_metadata = flags & EXCHGID4_FLAG_USE_PNFS_MDS != 0;
    let is_pnfs_data = flags & EXCHGID4_FLAG_USE_PNFS_DS != 0;

    let mut extras = Vec::new();
    if is_pnfs_metadata {
        extras.push("pNFS_MDS");
    }
    if is_pnfs_data {
        extras.push("pNFS_DS");
    }
    let extras_str = if extras.is_empty() { String::new() } else { format!(", {}", extras.join("+")) };

    // Extract the implementation identity (0 or 1 element per the RFC).
    let fingerprint = if let Some(id) = impl_id {
        // Format the build date if it looks like a real epoch timestamp.
        let date_str = u64::try_from(id.date.seconds).ok().filter(|secs| *secs > 0).map_or_else(String::new, format_epoch);

        if date_str.is_empty() { format!("{} [{}] (EXCHANGE_ID{extras_str})", id.name, id.domain) } else { format!("{} [{}] (built {}, EXCHANGE_ID{extras_str})", id.name, id.domain, date_str) }
    } else {
        // No impl_id but the EXCHANGE_ID succeeded -- still useful.
        format!("NFSv4.1 (no impl_id, EXCHANGE_ID{extras_str})")
    };

    tracing::info!("EXCHANGE_ID fingerprint: {fingerprint}");
    Some(fingerprint)
}

/// Format a Unix epoch timestamp as YYYY-MM-DD.
fn format_epoch(secs: u64) -> String {
    let (year, month, day, _, _, _) = secs_to_datetime(secs);
    format!("{year:04}-{month:02}-{day:02}")
}

// --- FSINFO properties (F-5.10) ---

/// RFC 1813 S3.3.19 (FSINFO) filesystem properties bitmask constants.
const FSF3_LINK: u32 = 0x0001;
const FSF3_SYMLINK: u32 = 0x0002;

/// Extract FSINFO `time_delta` and properties bitmask.
///
/// `time_delta` of {0, 1000} (1-microsecond) is a non-Linux fingerprint signal
/// (Linux uses nanosecond granularity). Missing `FSF3_LINK`/`FSF3_SYMLINK`
/// reduces the symlink/hardlink attack surface.
///
/// An FSINFO that fails, refused or unanswered, leaves both unknown and is
/// recorded as not tested.
async fn check_fsinfo_properties(nfs3: &Nfs3Client, root_fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>) {
    let info = match nfs3.info_fs(root_fh).await {
        Ok(info) => info,
        Err(e) => return not_tested(untested, &["F-5.10", "F-5.11"], Some(export_path), &format!("FSINFO failed: {e}")),
    };

    // Non-Linux fingerprint: time_delta = {0, 1000} means microsecond granularity.
    // Linux knfsd uses nanosecond ({0, 1}).  Microsecond granularity is seen on
    // Solaris, NetApp ONTAP (WAFL) and some appliances.  It is NOT specific to
    // Solaris; don't claim it is.
    if info.time_delta.seconds == 0 && info.time_delta.nseconds == 1000 {
        findings.push(make_finding(
            &FindingSpec {
                id: "F-5.10",
                title: "Non-Linux NFS server detected (microsecond time_delta)",
                desc: "FSINFO reports time_delta={0, 1000} (1-microsecond granularity). \
                       Linux knfsd uses nanosecond (time_delta={0, 1}). Microsecond granularity \
                       is seen on Solaris, NetApp ONTAP and other non-Linux NFS servers. \
                       Handle formats may differ from the Linux knfsd layout the escape \
                       engine targets.",
                evidence: &format!("time_delta={{{}, {}}}", info.time_delta.seconds, info.time_delta.nseconds),
                remediation: "Informational -- check the EXCHANGE_ID fingerprint to identify the server, \
                              and adjust escape strategy for non-Linux handle formats.",
                export: Some(export_path),
            },
            Severity::Info,
        ));
    }

    let no_link = (info.properties & FSF3_LINK) == 0;
    let no_symlink = (info.properties & FSF3_SYMLINK) == 0;
    if no_link || no_symlink {
        let mut missing = Vec::new();
        if no_link {
            missing.push("hard links (FSF3_LINK)");
        }
        if no_symlink {
            missing.push("symbolic links (FSF3_SYMLINK)");
        }
        findings.push(make_finding(
            &FindingSpec {
                id: "F-5.11",
                title: "Filesystem lacks link/symlink support (reduced attack surface)",
                desc: &format!(
                    "FSINFO properties indicate the filesystem does not support: {}. \
                     Symlink (F-4.4) and hardlink attacks are inapplicable on this export.",
                    missing.join(", ")
                ),
                evidence: &format!("properties={:#06x}", info.properties),
                remediation: "Informational -- no action required.",
                export: Some(export_path),
            },
            Severity::Info,
        ));
    }
}

// --- FSSTAT capacity ---

/// Check disk capacity and inode pressure via FSSTAT.
///
/// Fewer than 1000 `avail_files` signals inode exhaustion DoS potential.
///
/// An FSSTAT that fails, refused or unanswered, is recorded as not tested.
/// A file system that reports no file slots at all has no fixed supply of
/// them to run out of, and the finding does not apply.
async fn check_fsstat_capacity(nfs3: &Nfs3Client, root_fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>) {
    let stat = match nfs3.stat_fs(root_fh).await {
        Ok(stat) => stat,
        Err(e) => return not_tested(untested, &["F-5.12"], Some(export_path), &format!("FSSTAT failed: {e}")),
    };
    if stat.total_files == 0 {
        return;
    }
    if stat.avail_files < 1000 {
        let usage_pct = ((stat.total_files - stat.free_files) * 100) / stat.total_files;
        findings.push(make_finding(
            &FindingSpec {
                id: "F-5.12",
                title: "Near inode exhaustion (DoS risk)",
                desc: "FSSTAT reports fewer than 1000 available file slots. An attacker \
                       with write access can exhaust remaining inodes to deny file creation.",
                evidence: &format!("total_files={}, free_files={}, avail_files={}, usage={}%, total_bytes={}, free_bytes={}", stat.total_files, stat.free_files, stat.avail_files, usage_pct, stat.total_bytes, stat.free_bytes),
                remediation: "Expand filesystem capacity or restrict write access.",
                export: Some(export_path),
            },
            Severity::Medium,
        ));
    }
}

// --- Silly-rename detection ---

/// Detect `.nfs*` silly-rename files (open-unlinked indicators).
///
/// Linux NFS clients create `.nfs<inode><hex>` files when an open file is
/// unlinked. Their presence reveals actively-used files -- reconnaissance
/// signal for identifying overwrite targets (C702 Appendix A S A.8).
///
/// A root that cannot be listed, or that has more entries than are read, has
/// not been searched: recorded as not tested when no such file was seen.
async fn check_silly_renames(nfs3: &Nfs3Client, root_fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>) {
    /// Most entries of the export root that are read.
    const MAX_SEARCHED: usize = 2000;

    let listing = match nfs3.list_dir_capped(root_fh, MAX_SEARCHED).await {
        Ok(listing) => listing,
        Err(e) => return not_tested(untested, &["F-5.16"], Some(export_path), &format!("{ROOT_NOT_LISTED}: {e}")),
    };
    let entries = listing.value;
    let silly: Vec<&str> = entries.iter().map(|e| e.name.as_str()).filter(|n| is_silly_rename(n)).collect();
    if silly.is_empty() {
        if listing.truncated {
            not_tested(untested, &["F-5.16"], Some(export_path), &format!("only the first {MAX_SEARCHED} entries of the export root were examined"));
        }
        return;
    }
    let display: Vec<&str> = silly.iter().copied().take(10).collect();
    let truncated = if silly.len() > 10 { format!(" (+{} more)", silly.len() - 10) } else { String::new() };
    findings.push(make_finding(
        &FindingSpec {
            id: "F-5.16",
            title: "Silly-rename files detected (open-unlinked indicator)",
            desc: "The export root contains .nfs* files created by Linux NFS clients \
                   when an open file is deleted. These indicate actively-used files \
                   that can be overwritten via NFS (ETXTBSY is not enforced over NFS, \
                   C702 Appendix A S A.8).",
            evidence: &format!("count={}, names={display:?}{truncated}", silly.len()),
            remediation: "Informational -- used files can be identified and targeted for content replacement.",
            export: Some(export_path),
        },
        Severity::Info,
    ));
}

fn is_silly_rename(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(".nfs") else { return false };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_hexdigit())
}

// --- Write verifier reboot oracle ---

/// Probe the server's write verifier twice to detect a reboot between probes.
///
/// A zero-count COMMIT (RFC 1813 S3.3.21) is a no-op on the data path but returns
/// the current `writeverf3`.  The server regenerates this opaque 8-byte value on
/// reboot (or when its volatile write cache is discarded). Two consecutive probes
/// that return the same verifier confirm the server has been up continuously;
/// a mismatch means a restart occurred between them.
///
/// A COMMIT that got no answer is recorded as not tested. One the server
/// answers with a status is left unrecorded: F-5.17 presupposes a server
/// that takes a COMMIT like this one, and such a server does not.
async fn check_write_verifier(nfs3: &Nfs3Client, root_fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>) {
    let mut unanswered = |fault: &Nfs3Fault<RpcError>| untested.extend(v3_no_answer(fault).map(|why| Untested::new("F-5.17", export_path, format!("COMMIT failed: {why}"))));
    let verf1 = match nfs3.commit_verifier(root_fh).await {
        Ok(verf) => verf,
        Err(e) => return unanswered(&e),
    };
    let verf2 = match nfs3.commit_verifier(root_fh).await {
        Ok(verf) => verf,
        Err(e) => return unanswered(&e),
    };

    let hex = |v: &[u8; 8]| -> String {
        use std::fmt::Write as _;
        v.iter().fold(String::with_capacity(16), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    };

    if verf1 == verf2 {
        tracing::debug!(verifier = %hex(&verf1), export = export_path, "write verifier stable");
    } else {
        findings.push(make_finding(
            &FindingSpec {
                id: "F-5.17",
                title: "Write verifier changed between probes (server reboot detected)",
                desc: "Two consecutive zero-count COMMIT calls returned different writeverf3 \
                       values. Per RFC 1813 S3.3.21 the server regenerates this verifier on \
                       reboot. A verifier change means the server restarted (or flushed its \
                       volatile write cache) between the two probes. Any data previously \
                       written with UNSTABLE stability that was not re-committed is lost.",
                evidence: &format!("verf1={}, verf2={}", hex(&verf1), hex(&verf2)),
                remediation: "Investigate server stability. Clients with outstanding UNSTABLE \
                              writes must re-send them when the verifier changes.",
                export: Some(export_path),
            },
            Severity::Medium,
        ));
    }
}

// --- RQUOTA UID enumeration ---

/// F-5.15: rquotad reveals active UIDs via quota queries.
///
/// Probes rquotad (program 100011 v1) on the portmapper-resolved port.
/// GETQUOTA with a UID returns disk usage if the UID has a quota record
/// or has consumed any space. The finding lists the active UIDs so the
/// operator can target them (`--uid`, `uid-spray`); nothing feeds them to the
/// credential ladder automatically. The `bsize` field leaks the filesystem
/// block size.
///
/// rquotad not being registered is the answer. A portmapper that answered
/// earlier in the run (`portmapper_seen`) and cannot be asked now, and
/// queries rquotad left unanswered, are recorded as not tested when nothing
/// was found.
async fn check_rquota(portmap: Option<&PortmapClient>, portmapper_seen: bool, addr: SocketAddr, export_path: &str, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) {
    // rquotad has no fixed port; without the portmapper (--skip-rpc) there is
    // nothing to probe. RQUOTA is program 100011 (RFC 1094 era, rquota.x).
    let Some(portmap) = portmap else { return };
    stealth.wait().await;
    let rquota_port = match portmap.query_port(addr, 100_011, 1).await {
        Ok(port) if port > 0 => port,
        Ok(_) => return,
        // The portmapper answered: rquotad is not registered. That is the
        // answer, the same as a port of zero.
        Err(e) if e.chain().any(|cause| matches!(cause.downcast_ref::<onc_rpcbind::PortmapError>(), Some(onc_rpcbind::PortmapError::ProgramUnavailable))) => return,
        Err(e) => {
            // F-5.15 presupposes a portmapper that can be asked. One that
            // never answered is not that; one that did, and now does not,
            // leaves the question open.
            if portmapper_seen {
                untested.push(Untested::new("F-5.15", export_path, format!("the portmapper could not be asked for rquotad: {}", causes(&e))));
            }
            return;
        },
    };

    let rquota_addr = SocketAddr::new(addr.ip(), rquota_port);
    let probe_uids: &[u32] = &[0, 1000, 65534];
    let mut active: Vec<String> = Vec::new();
    let mut block_size: Option<u32> = None;
    // Queries that got no answer: any of them could have been the one that
    // shows an active ID.
    let mut unanswered: Vec<String> = Vec::new();

    for &uid in probe_uids {
        let result = match in_time(tokio::time::timeout(timeout, crate::proto::rquota::getquota(rquota_addr, export_path, uid, proxy, hostname, stealth)).await, "GETQUOTA") {
            Ok(result) => result,
            Err(why) => {
                unanswered.push(why);
                continue;
            },
        };
        if let Some(ref quota) = result.quota {
            if block_size.is_none() && quota.bsize > 0 {
                block_size = Some(quota.bsize);
            }
            if quota.curblocks > 0 || quota.curfiles > 0 {
                active.push(format!("uid={uid} blocks={} files={}", quota.curblocks, quota.curfiles));
            }
        }
    }

    // --- RQUOTA v2 GID probing ---
    let mut active_gids: Vec<String> = Vec::new();
    stealth.wait().await;
    let v2_available = match portmap.query_port(addr, 100_011, 2).await {
        Ok(port) => port > 0,
        Err(e) => {
            unanswered.push(format!("the portmapper could not be asked for rquotad version 2: {}", causes(&e)));
            false
        },
    };

    if v2_available {
        let gid_candidates: &[u32] = &[0, 100, 1000, 65534];
        for &gid in gid_candidates {
            let result = match in_time(tokio::time::timeout(timeout, crate::proto::rquota::getquota_v2(rquota_addr, export_path, gid, 1, proxy, hostname, stealth)).await, "GETQUOTA") {
                Ok(result) => result,
                Err(why) => {
                    unanswered.push(why);
                    continue;
                },
            };
            if let Some(ref quota) = result.quota
                && (quota.curblocks > 0 || quota.curfiles > 0)
            {
                active_gids.push(format!("gid={gid} blocks={} files={}", quota.curblocks, quota.curfiles));
            }
        }
    }

    if active.is_empty() && active_gids.is_empty() && block_size.is_none() {
        if let Some(first) = unanswered.first() {
            untested.push(Untested::new("F-5.15", export_path, format!("rquotad queries went unanswered ({}), the first: {first}", unanswered.len())));
        }
        return;
    }

    let mut evidence_parts: Vec<String> = Vec::new();
    if let Some(bs) = block_size {
        evidence_parts.push(format!("block_size={bs}"));
    }
    if !active.is_empty() {
        evidence_parts.push(format!("active_uids: {}", active.join(", ")));
    }
    if !active_gids.is_empty() {
        evidence_parts.push(format!("active_gids: {}", active_gids.join(", ")));
    }

    let desc = if active_gids.is_empty() {
        "The rquotad service (program 100011) returned quota data for probed UIDs. \
         GETQUOTA reveals which UIDs have disk activity (file/block counts), enabling \
         targeted credential selection. The block size field fingerprints the filesystem."
    } else {
        "The rquotad service (program 100011) returned quota data for probed UIDs and GIDs. \
         GETQUOTA v1 reveals UID activity; v2 extends this to group quotas, enabling targeted \
         GID injection (F-1.3). The block size field fingerprints the filesystem."
    };

    findings.push(make_finding(
        &FindingSpec {
            id: "F-5.15",
            title: "rquotad exposes UID/GID activity via quota queries",
            desc,
            evidence: &evidence_parts.join("; "),
            remediation: "Restrict rquotad access via host-based ACLs or firewall rules. \
                          Consider disabling rquotad if remote quota queries are not needed.",
            export: Some(export_path),
        },
        Severity::Medium,
    ));
}

// --- Null-filename server fingerprint ---

/// How a null-filename fingerprint starts when the probe showed nothing
/// about the server; `check_execute_implies_read` goes by it.
const INDETERMINATE: &str = "Indeterminate";

/// Fingerprint the NFS server implementation by sending a zero-length filename LOOKUP.
///
/// RFC 1813 sec. 3.2 says LOOKUP with a null-string filename must return
/// `NFS3ERR_ACCES`.  Linux knfsd rejects the request at the XDR decode layer
/// before the NFS procedure runs, surfacing as RPC `GARBAGE_ARGS` instead.
/// This one-call divergence is an unauthenticated, cheap implementation
/// discriminator:
///   - `NFS3ERR_ACCES`  -> spec-conformant (Solaris, NetApp, FreeBSD)
///   - `GARBAGE_ARGS`   -> Linux knfsd (XDR-level rejection)
///   - other NFS status / RPC error -> unknown / atypical implementation
async fn check_null_filename_fingerprint(nfs3: &Nfs3Client, root_fh: &FileHandle) -> String {
    // Construct LOOKUP with a zero-length filename against the export root.
    let args = LOOKUP3args { what: diropargs3 { dir: root_fh.to_nfs_fh3(), name: filename3(Opaque::borrowed(b"")) } };

    match nfs3.lookup(&args).await {
        Ok(Nfs3Result::Err((nfsstat3::NFS3ERR_ACCES, _))) => {
            // Spec-conformant: server parsed the XDR and returned the mandated
            // status for a null-string filename (RFC 1813 sec. 3.2).
            "Spec-conformant (null-filename -> NFS3ERR_ACCES)".to_owned()
        },
        Ok(Nfs3Result::Err((status, _))) => {
            // Server parsed the XDR but returned a different NFS error.
            format!("Unknown (null-filename -> {status:?})")
        },
        Ok(Nfs3Result::Ok(_)) => {
            // Server accepted a zero-length filename LOOKUP -- very unusual.
            "Unknown (null-filename LOOKUP succeeded)".to_owned()
        },
        Ok(_) => format!("{INDETERMINATE} (unexpected result shape)"),
        Err(RpcError::GarbageArgs) => {
            // Linux knfsd: the XDR decoder rejects the zero-length filename
            // before the NFS LOOKUP procedure runs.
            "Linux knfsd (null-filename -> GARBAGE_ARGS)".to_owned()
        },
        Err(e) => {
            // Transport or other RPC-level failure -- not diagnostic.
            tracing::debug!("null-filename fingerprint probe failed: {e}");
            format!("{INDETERMINATE} ({e})")
        },
    }
}

// --- NFS_ACL POSIX ACL enumeration ---

/// F-5.14: POSIX ACL entries reveal access grants beyond mode bits.
///
/// Probes the `NFS_ACL` sideband protocol (program 100227 v3, GETACL proc 1)
/// on the NFS port. If the server returns named USER or GROUP ACL entries,
/// those UIDs/GIDs have access paths invisible to mode-bit analysis.
///
/// A server without the `NFS_ACL` program, one that turns the caller away, and
/// a file system that keeps no ACLs have answered. A GETACL that got no
/// reply, or failed with any other status, is recorded as not tested.
async fn check_nfs_acl(addr: SocketAddr, nfs_port: u16, export_fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) {
    /// GETACL statuses that answer the check, in the numbering `NFS_ACL` takes
    /// from NFSv3 (RFC 1813 sec. 2.6): the caller may not read the ACL
    /// (`NFS3ERR_PERM` 1, `NFS3ERR_ACCES` 13), or the file system keeps none
    /// (`NFS3ERR_NOTSUPP` 10004).
    const ANSWERS: [u32; 3] = [1, 13, 10_004];

    let nfs_addr = SocketAddr::new(addr.ip(), nfs_port);
    let result = match tokio::time::timeout(timeout, crate::proto::nfs_acl::getacl3(nfs_addr, export_fh.as_bytes(), proxy, hostname, stealth)).await {
        Ok(Ok(result)) => result,
        Ok(Err(e)) => {
            tracing::debug!(export = export_path, "NFS_ACL GETACL RPC error");
            if !rpc_cause(&e).is_some_and(rpc_refused) {
                untested.push(Untested::new("F-5.14", export_path, format!("NFS_ACL GETACL failed: {}", causes(&e))));
            }
            return;
        },
        Err(_) => {
            tracing::debug!(export = export_path, "NFS_ACL GETACL timed out");
            return not_tested(untested, &["F-5.14"], Some(export_path), "NFS_ACL GETACL got no answer in time");
        },
    };
    if result.status != 0 {
        if !ANSWERS.contains(&result.status) {
            untested.push(Untested::new("F-5.14", export_path, format!("NFS_ACL GETACL failed with status {}", result.status)));
        }
        return;
    }

    let named_users: Vec<&crate::proto::nfs_acl::AclEntry> = result.access_acl.iter().filter(|e| e.tag == crate::proto::nfs_acl::ACL_USER).collect();
    let named_groups: Vec<&crate::proto::nfs_acl::AclEntry> = result.access_acl.iter().filter(|e| e.tag == crate::proto::nfs_acl::ACL_GROUP).collect();
    let default_named: Vec<&crate::proto::nfs_acl::AclEntry> = result.default_acl.iter().filter(|e| e.tag == crate::proto::nfs_acl::ACL_USER || e.tag == crate::proto::nfs_acl::ACL_GROUP).collect();

    if named_users.is_empty() && named_groups.is_empty() && default_named.is_empty() {
        return;
    }

    let mut parts: Vec<String> = Vec::new();
    for e in &named_users {
        parts.push(format!("uid={} {}", e.id, e.perm_string()));
    }
    for e in &named_groups {
        parts.push(format!("gid={} {}", e.id, e.perm_string()));
    }
    for e in &default_named {
        parts.push(format!("default:{}={} {}", e.type_name().to_lowercase(), e.id, e.perm_string()));
    }

    let evidence = format!("NFS_ACL GETACL returned {} named entries on export root: {}", named_users.len() + named_groups.len() + default_named.len(), parts.join(", "));

    findings.push(make_finding(
        &FindingSpec {
            id: "F-5.14",
            title: "POSIX ACL entries expose access beyond mode bits",
            desc: "The NFS_ACL sideband protocol (program 100227) returned named USER or GROUP \
                   ACL entries on the export root. These grant access to specific UIDs/GIDs \
                   that are invisible to standard mode-bit analysis and may not appear in \
                   READDIRPLUS file ownership.",
            evidence: &evidence,
            remediation: "Review POSIX ACLs on exported directories. Remove unnecessary named \
                          ACL entries or restrict NFS_ACL program access.",
            export: Some(export_path),
        },
        Severity::Medium,
    ));
}

// --- NFSv4 LOOKUPP escape and cross-export lateral checks ---

/// F-2.11: LOOKUPP from a subdirectory export reaches the filesystem root.
///
/// LOOKUPP (RFC 7530 S16.14) walks to the parent directory. If the export is a
/// subdirectory, repeated LOOKUPP eventually reaches the filesystem root,
/// bypassing the export boundary without MOUNT. The check walks LOOKUPP until
/// the handle stabilises (root is its own parent) or the server denies the
/// request at the boundary.
///
/// Climbing is not the finding. Every NFSv4 server publishes a path of
/// directories from its root down to each export, the pseudo-filesystem
/// (RFC 7530 S7.3), and LOOKUPP from an export walks back up it by design:
/// on Linux the top of that climb shows the one name that leads to the
/// exports and nothing else of the server's `/`. The finding is raised when
/// the top of the climb shows the contents of a real root file system
/// ([`root_contents_seen`]).
///
/// The server declining the LOOKUPP is the boundary holding. An export that
/// could not be reached, and a climb cut short before its first step by a
/// call that got no answer, are recorded as not tested.
async fn check_nfs4_lookupp_escape(addr: SocketAddr, nfs_port: u16, export_path: &str, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) {
    const MAX_DEPTH: usize = 64;

    let mut gap = |why: &str| not_tested(untested, &["F-2.11"], Some(export_path), why);

    let mut client = match connect_nfs4_root(addr, nfs_port, proxy, hostname, stealth, timeout).await {
        Ok(client) => client,
        Err(why) => return gap(&why),
    };

    let components = crate::proto::sideband::export_components(export_path);
    let export_fh = match nfs4_export_fh(&mut client, &components).await {
        Ok(fh) => fh,
        Err(why) => return gap(&why),
    };

    let mut current_fh = export_fh.clone();
    let mut depth: usize = 0;
    // Why the climb stopped, when it was not the server that stopped it.
    let mut cut_short: Option<String> = None;

    loop {
        if depth >= MAX_DEPTH {
            break;
        }
        let parent_fh = match nfs4_parent(&mut client, &current_fh).await {
            Ok(Some(fh)) => fh,
            Ok(None) => break,
            Err(why) => {
                cut_short = Some(why);
                break;
            },
        };
        if parent_fh == current_fh {
            break;
        }
        current_fh = parent_fh;
        depth += 1;
    }

    if depth == 0 || current_fh == export_fh {
        if let Some(why) = cut_short {
            gap(&why);
        }
        return;
    }

    // What the top of the climb shows. Only a real root is an escape: the
    // pseudo-filesystem's own top is where every NFSv4 client starts.
    let seen = nfs4_root_contents(&mut client, &current_fh, export_path).await;
    if !root_contents_seen(&seen) {
        tracing::debug!(%export_path, depth, ?seen, "LOOKUPP climbed within the published namespace; no root file system contents at its top");
        return;
    }
    let evidence = format!("LOOKUPP traversed {depth} levels above the export boundary; at the top, LOOKUP found {}.", seen.join(", "));

    findings.push(make_finding(
        &FindingSpec {
            id: "F-2.11",
            title: "NFSv4 LOOKUPP export escape -- filesystem root reachable",
            desc: "LOOKUPP from a subdirectory export reaches parent directories above the \
                   export boundary. Repeated traversal reaches the filesystem root, exposing \
                   the entire filesystem to any client with NFSv4 access (RFC 7530 S16.14).",
            evidence: &evidence,
            remediation: "Bind-mount the export directory to isolate its namespace, or set \
                          crossmnt/nohide export options explicitly. Consider dedicated filesystem \
                          per export.",
            export: Some(export_path),
        },
        Severity::Critical,
    ));
}

/// F-2.12: cross-export lateral access via NFSv4 pseudo-root.
///
/// Walking LOOKUPP from the export up to the pseudo-root, a READDIR at each
/// level reveals the entries beside the export's own path -- other exports,
/// or pseudo-directories leading to them -- and LOOKUP into any of them
/// grants access regardless of MOUNT-level IP ACLs. This bypasses MOUNT
/// entirely because NFSv4 does not use MOUNT.
///
/// Only a single-component export path checks the pseudo-root alone; for a
/// deeper one every ancestor level is checked, so `/srv/nfs/private` is found
/// from `/srv/nfs/public`.
///
/// A parent the server will not give or will not list, and a sibling it will
/// not look up, are answers. An export that could not be reached, and calls
/// on the way up that got no answer, are recorded as not tested when no
/// sibling was reached. An export at `/` has nothing beside it.
async fn check_nfs4_cross_export(addr: SocketAddr, nfs_port: u16, export_path: &str, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) {
    use crate::proto::nfs4::types::ArgOp;

    let mut gap = |why: &str| not_tested(untested, &["F-2.12"], Some(export_path), why);

    let mut client = match connect_nfs4_root(addr, nfs_port, proxy, hostname, stealth, timeout).await {
        Ok(client) => client,
        Err(why) => return gap(&why),
    };

    // Navigate to the export, then LOOKUPP to the pseudo-root parent.
    let components = crate::proto::sideband::export_components(export_path);
    if components.is_empty() {
        return;
    }

    let export_fh = match nfs4_export_fh(&mut client, &components).await {
        Ok(fh) => fh,
        Err(why) => return gap(&why),
    };

    // Walk up one LOOKUPP at a time to the pseudo-root. At each level the
    // parent lists the export's own path component plus any siblings; only
    // the siblings are other exports (or pseudo-directories leading to them).
    // Excluding the export's own component per level keeps its ancestors --
    // "srv" above /srv/nfs/public -- from being reported as siblings.
    let mut current_fh = export_fh;
    let mut entries_seen = 0usize;
    let mut reachable: Vec<String> = Vec::new();
    // Calls on the way up that got no answer.
    let mut unanswered: Vec<String> = Vec::new();
    for depth in (0..components.len()).rev() {
        let parent_fh = match nfs4_parent(&mut client, &current_fh).await {
            Ok(Some(fh)) => fh,
            Ok(None) => break,
            Err(why) => {
                unanswered.push(why);
                break;
            },
        };
        if parent_fh == current_fh {
            break;
        }

        let names = match nfs4_names(&mut client, &parent_fh).await {
            Ok(names) => names,
            Err(why) => {
                unanswered.push(why);
                Vec::new()
            },
        };
        for (name, path) in siblings_at_level(&components, depth, &names) {
            entries_seen += 1;
            let ops = vec![ArgOp::Putfh(parent_fh.clone()), ArgOp::Lookup(name.as_bytes().to_vec()), ArgOp::Getfh];
            match client.compound(ops).await {
                Ok(res) if res.status == 0 => reachable.push(path),
                Ok(res) if res.nfs_status().is_transient() => unanswered.push(format!("LOOKUP failed: {}", res.nfs_status())),
                Ok(_) => {},
                Err(e) => unanswered.push(format!("LOOKUP failed: {}", causes(&e))),
            }
        }
        current_fh = parent_fh;
    }

    if reachable.is_empty() {
        if let Some(first) = unanswered.first() {
            gap(&format!("calls on the way to the pseudo-root went unanswered ({}), the first: {first}", unanswered.len()));
        }
        return;
    }

    let evidence = format!("LOOKUPP from {export_path} walked toward the pseudo-root. READDIR found {entries_seen} entries outside the export's own path. {} reachable via LOOKUP: {}", reachable.len(), reachable.join(", "));

    findings.push(make_finding(
        &FindingSpec {
            id: "F-2.12",
            title: "NFSv4 cross-export lateral access via pseudo-root",
            desc: "The NFSv4 pseudo-filesystem connects all exports under a shared namespace. \
                   A client with access to one export can LOOKUPP to the shared parent and \
                   LOOKUP into sibling exports, bypassing MOUNT-level IP ACLs entirely \
                   (RFC 7530 S7.3).",
            evidence: &evidence,
            remediation: "Isolate exports on separate pseudo-root branches. Consider binding \
                          sensitive exports under unique pseudo-paths that do not share a parent \
                          with open exports.",
            export: Some(export_path),
        },
        Severity::High,
    ));
}

/// Paths that exist on a Unix root file system, two components each and in
/// five different top-level directories.
const ROOT_PROBES: [[&str; 2]; 5] = [["etc", "passwd"], ["bin", "sh"], ["usr", "bin"], ["var", "log"], ["lib", "modules"]];

/// The [`ROOT_PROBES`] that can tell a real root from a pseudo-filesystem
/// when climbing from `export_path`.
///
/// A pseudo-filesystem shows a top-level directory only when an export lies
/// under it, so the directory the export itself lies under proves nothing
/// and is left out.
fn root_probes_for(export_path: &str) -> Vec<[&'static str; 2]> {
    let own_top = export_path.trim_start_matches('/').split('/').next().unwrap_or_default();
    ROOT_PROBES.into_iter().filter(|[top, _]| *top != own_top).collect()
}

/// Whether what was found at the top of a LOOKUPP climb is a real root file
/// system: paths under two different top-level directories. One could be a
/// second export that happens to live under a system directory; two is the
/// server's own tree.
fn root_contents_seen(found: &[String]) -> bool {
    found.len() >= 2
}

/// Look the [`root_probes_for`] `export_path` up from `fh`, each in one
/// COMPOUND, and return the ones that exist, as `top/name`.
async fn nfs4_root_contents(client: &mut crate::proto::nfs4::compound::Nfs4DirectClient, fh: &[u8], export_path: &str) -> Vec<String> {
    use crate::proto::nfs4::types::ArgOp;
    let mut found = Vec::new();
    for [top, name] in root_probes_for(export_path) {
        let ops = vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Lookup(top.as_bytes().to_vec()), ArgOp::Lookup(name.as_bytes().to_vec()), ArgOp::Getfh];
        if let Ok(res) = client.compound(ops).await
            && res.status == 0
        {
            found.push(format!("{top}/{name}"));
        }
    }
    found
}

// --- Finding construction ---

/// Grouped string fields for `make_finding()`  --  keeps arg count under the clippy limit.
struct FindingSpec<'a> {
    id: &'a str,
    title: &'a str,
    desc: &'a str,
    evidence: &'a str,
    remediation: &'a str,
    export: Option<&'a str>,
}

/// Construct a Finding from a `FindingSpec` and severity.
///
/// Centralizes finding construction so all callsites are consistent.
fn make_finding(spec: &FindingSpec<'_>, sev: Severity) -> Finding {
    Finding { id: spec.id.to_owned(), title: spec.title.to_owned(), severity: sev, description: spec.desc.to_owned(), evidence: spec.evidence.to_owned(), remediation: spec.remediation.to_owned(), export: spec.export.map(str::to_owned) }
}

/// Get the current UTC timestamp as an ISO 8601 string.
///
/// Uses `std::time::SystemTime` to avoid adding a chrono dependency.
fn chrono_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    // Format as YYYY-MM-DDTHH:MM:SSZ (manual, no chrono dep).
    let (year, month, day, hour, min, sec) = secs_to_datetime(secs);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Decompose Unix epoch seconds into (year, month, day, hour, minute, second).
///
/// Implements the Gregorian calendar algorithm from the C standard library.
/// Only used for timestamp formatting  --  not a general-purpose calendar.
const fn secs_to_datetime(secs: u64) -> (u64, u64, u64, u64, u64, u64) {
    let sec = secs % 60;
    let min = (secs / 60) % 60;
    let hour = (secs / 3600) % 24;
    let days = secs / 86400;
    // Shift epoch from 1970-01-01 to 2000-03-01 for simpler leap-year math.
    let days400 = days + 719_468;
    let era = days400 / 146_097;
    let doe = days400 % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let month_pos = (5 * doy + 2) / 153;
    let day = doy - (153 * month_pos + 2) / 5 + 1;
    let month = if month_pos < 10 { month_pos + 3 } else { month_pos - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day, hour, min, sec)
}

/// Open a TCP connection to `target`, tunnelling through the SOCKS5 proxy when one is configured.
///
/// Lightweight wrapper so the WebNFS probe does not leak the operator's IP.
async fn connect_tcp(target: SocketAddr, proxy: Option<&str>) -> std::io::Result<tokio::net::TcpStream> {
    if let Some(p) = proxy {
        let proxy_addr = parse_proxy_addr(p).map_err(std::io::Error::other)?;
        socks5_connect(proxy_addr, target).await
    } else {
        tokio::net::TcpStream::connect(target).await
    }
}

/// NFS versions served on `nfs_port`, found without the portmapper.
///
/// Used under `--skip-rpc`: one RPC NULL per version on the NFS port. A
/// `PROG_MISMATCH` reply, a refused connection, or no answer within
/// `timeout` means the version is not served (RFC 5531 sec. 9).
async fn probe_nfs_versions_direct(addr: SocketAddr, nfs_port: u16, proxy: Option<&str>, stealth: &StealthConfig, timeout: std::time::Duration) -> Vec<u32> {
    let mut versions = Vec::new();
    for version in [2, 3, 4] {
        stealth.wait().await;
        if crate::cli::shell::verify_nfs_version_tcp(addr.ip(), nfs_port, version, timeout, proxy).await {
            versions.push(version);
        }
    }
    tracing::debug!(%addr, nfs_port, ?versions, "NFS versions detected without portmapper");
    versions
}

/// Connect to the NFS port via NFSv4 with AUTH_NONE (probe timeout).
///
/// `Err` is what to record: the connection failed, or timed out.
async fn connect_nfs4_anon(addr: SocketAddr, nfs_port: u16, proxy: Option<&str>, stealth: &StealthConfig, timeout: std::time::Duration) -> Result<crate::proto::nfs4::compound::Nfs4DirectClient, String> {
    let nfs4_addr = SocketAddr::new(addr.ip(), nfs_port);
    let connect = tokio::time::timeout(timeout, crate::proto::nfs4::compound::Nfs4DirectClient::connect_proxy(nfs4_addr, proxy)).await;
    in_time(connect, NFS4_CONNECTION).map(|c| c.with_stealth(stealth.clone()))
}

/// Entries of the directory at `depth` levels below the pseudo-root, on the way
/// up from an export at `components`, that are not on the export's own path:
/// `(name, full path)` for each. `depth` indexes the export's own component at
/// that level, which is left out along with `.` and `..`.
fn siblings_at_level<'a>(components: &[&str], depth: usize, names: &'a [String]) -> Vec<(&'a str, String)> {
    let own = components.get(depth).copied().unwrap_or_default();
    let prefix = components.get(..depth).unwrap_or_default().iter().fold(String::new(), |mut acc, c| {
        acc.push('/');
        acc.push_str(c);
        acc
    });
    names.iter().map(String::as_str).filter(|n| *n != own && *n != "." && *n != "..").map(|n| (n, format!("{prefix}/{n}"))).collect()
}

/// Connect to the NFS port via NFSv4 with AUTH_SYS uid=0 (probe timeout).
///
/// `Err` is what to record: the connection failed, or timed out.
async fn connect_nfs4_root(addr: SocketAddr, nfs_port: u16, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) -> Result<crate::proto::nfs4::compound::Nfs4DirectClient, String> {
    let nfs4_addr = SocketAddr::new(addr.ip(), nfs_port);
    let connect = tokio::time::timeout(timeout, crate::proto::nfs4::compound::Nfs4DirectClient::connect_with_auth_proxy(nfs4_addr, 0, 0, hostname, proxy)).await;
    in_time(connect, NFS4_CONNECTION).map(|c| c.with_stealth(stealth.clone()))
}

/// Discover NFS exports by walking the NFSv4 pseudo-filesystem.
///
/// The pseudo-FS connects all exports under a shared namespace. Each real
/// export has a different fsid from its pseudo-directory parent. This walks
/// the tree from PUTROOTFH, comparing fsid at each level, and records the
/// path where the fsid changes as an export mount point.
///
/// `Err` is why the walk could not start. A directory further down that
/// cannot be listed or looked up is passed over.
async fn discover_v4_exports(addr: SocketAddr, nfs_port: u16, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) -> Result<Vec<ExportEntry>, String> {
    use crate::proto::nfs4::types::{ArgOp, AttrRequest, ResOpData};

    // Pseudo-FS directories nest no deeper than the deepest export path, so
    // the depth cap only stops a server that loops; the visit budget bounds
    // the RPC count on a namespace with many pseudo-directories.
    const MAX_DEPTH: usize = 16;
    const MAX_DIRS: usize = 256;

    let mut client = connect_nfs4_root(addr, nfs_port, proxy, hostname, stealth, timeout).await?;

    // Get the pseudo-root's fsid as the baseline.
    let ops = vec![ArgOp::Putrootfh, ArgOp::Getattr(AttrRequest::fsid_only())];
    let res = client.compound(ops).await.map_err(|e| format!("GETATTR of the pseudo-root failed: {}", causes(&e)))?;
    if res.status != 0 {
        return Err(format!("GETATTR of the pseudo-root failed: {}", res.nfs_status()));
    }
    let root_fsid = res.results.iter().find_map(|op| if let ResOpData::Getattr(attrs) = &op.data { attrs.fsid } else { None });
    let root_fsid = root_fsid.ok_or_else(|| "the pseudo-root's fsid was not returned".to_owned())?;

    // Get root FH for READDIR.
    let root_fh = client.get_root_fh().await.map_err(|e| causes(&e))?;

    let mut exports = Vec::new();
    // DFS stack: (dir_fh, dir_fsid, path_prefix, depth below the pseudo-root)
    let mut stack: Vec<(Vec<u8>, (u64, u64), String, usize)> = vec![(root_fh, root_fsid, String::new(), 0)];
    let mut visited = 0usize;

    while let Some((dir_fh, parent_fsid, prefix, depth)) = stack.pop() {
        if visited >= MAX_DIRS {
            tracing::warn!(visited, "NFSv4 pseudo-FS walk stopped at its directory budget");
            break;
        }
        visited += 1;

        let Ok(entries) = client.list_dir(&dir_fh).await else { continue };

        for name in &entries {
            if name == "." || name == ".." {
                continue;
            }

            // LOOKUP + GETATTR(fsid) + GETFH on each child.
            let ops = vec![ArgOp::Putfh(dir_fh.clone()), ArgOp::Lookup(name.as_bytes().to_vec()), ArgOp::Getattr(AttrRequest::fsid_only()), ArgOp::Getfh];
            let Ok(res) = client.compound(ops).await else { continue };
            if res.status != 0 {
                continue;
            }

            let child_fsid = res.results.iter().find_map(|op| if let ResOpData::Getattr(attrs) = &op.data { attrs.fsid } else { None });
            let child_fh = res.results.iter().find_map(|op| if let ResOpData::Fh(fh) = &op.data { Some(fh.clone()) } else { None });

            let child_path = if prefix.is_empty() { format!("/{name}") } else { format!("{prefix}/{name}") };

            match (child_fsid, child_fh) {
                (Some(fsid), Some(_)) if fsid != parent_fsid => {
                    // fsid changed -- this is a real export mount point.
                    tracing::info!(path = %child_path, "NFSv4 pseudo-FS: discovered export");
                    exports.push(ExportEntry { path: child_path, allowed_hosts: Vec::new(), hosts_known: false, auth_flavors: vec![1], handle_hex: String::new() });
                },
                (Some(_), Some(fh)) if depth + 1 < MAX_DEPTH => {
                    // Same fsid -- still in pseudo-FS, recurse deeper.
                    stack.push((fh, parent_fsid, child_path, depth + 1));
                },
                _ => {},
            }
        }
    }

    if !exports.is_empty() {
        tracing::info!(count = exports.len(), "NFSv4 pseudo-FS walk discovered exports");
    }
    Ok(exports)
}

/// Detect a flat-namespace NFSv4 server (e.g. Amazon EFS) where the pseudo-root
/// IS the real filesystem — there are no fsid boundaries and no child exports.
///
/// Checks whether the pseudo-root has real file content (non-empty READDIR) by
/// issuing PUTROOTFH + READDIR, then SECINFO on the first entry.  If the root
/// contains entries and SECINFO succeeds, the server is a flat namespace and we
/// return a synthetic export entry for "/" so the analyzer's per-export checks
/// can run.
///
/// `Ok(None)` is a root that is no such export; `Err` is why the probe could
/// not tell.
async fn probe_v4_flat_namespace(addr: SocketAddr, nfs_port: u16, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) -> Result<Option<ExportEntry>, String> {
    use crate::proto::nfs4::types::ArgOp;

    let mut client = connect_nfs4_root(addr, nfs_port, proxy, hostname, stealth, timeout).await?;

    // Try to list the pseudo-root.  On a flat-namespace server this returns
    // real directory entries (files, subdirectories); on a pure pseudo-FS it
    // returns only the export mount-point names, which discover_v4_exports
    // already handled.  We get here only when that walk found nothing, so any
    // READDIR content means the root itself is the filesystem.
    let root_fh = client.get_root_fh().await.map_err(|e| causes(&e))?;
    let entries = client.list_dir(&root_fh).await.map_err(|e| causes(&e))?;

    // Filter out "." and "..".
    let real_entries: Vec<&String> = entries.iter().filter(|n| *n != "." && *n != "..").collect();

    // Confirm it's not a pseudo-FS by checking SECINFO on the first real entry.
    // A pseudo-FS directory returns NFS4ERR_WRONGSEC for SECINFO; a real export
    // returns auth flavors.  On a flat namespace, the root path itself is "/".
    let Some(first_entry) = real_entries.first() else { return Ok(None) };
    let ops = vec![ArgOp::Putrootfh, ArgOp::Secinfo(first_entry.as_bytes().to_vec())];
    let secinfo = client.compound(ops).await.map_err(|e| format!("SECINFO failed: {}", causes(&e)))?;
    if secinfo.nfs_status().is_transient() {
        return Err(format!("SECINFO failed: {}", secinfo.nfs_status()));
    }

    if secinfo.status == 0 {
        tracing::info!(entries = real_entries.len(), "NFSv4 flat namespace: root has real content");
        Ok(Some(ExportEntry { path: "/".to_owned(), allowed_hosts: Vec::new(), hosts_known: false, auth_flavors: vec![1], handle_hex: String::new() }))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `AUTH_TOOWEAK` is the RPC layer turning the flavor down; a status, any
    /// other refusal and a lost reply are something else.
    #[test]
    fn a_too_weak_refusal_is_told_from_other_failures() {
        use crate::cli::probe::refused_as_too_weak;
        use onc_rpc_client::rpc::auth_stat;
        assert!(refused_as_too_weak(&Nfs3Fault::Rpc(RpcError::Auth(auth_stat::AUTH_TOOWEAK))));
        assert!(!refused_as_too_weak(&Nfs3Fault::Rpc(RpcError::Auth(auth_stat::AUTH_BADCRED))));
        assert!(!refused_as_too_weak(&Nfs3Fault::Rpc(RpcError::ProgUnavail)));
        assert!(!refused_as_too_weak(&Nfs3Fault::Status(Nfs3Error::Acces)));

        let finding = auth_tooweak_finding("/srv/krb");
        assert_eq!((finding.id.as_str(), finding.export.as_deref()), ("F-1.8", Some("/srv/krb")));
        assert!(finding.evidence.contains("/srv/krb") && finding.evidence.contains("AUTH_TOOWEAK"));
    }

    /// Only a LOOKUP that got into the export, or was turned away for its
    /// flavor, says anything about the flavor.
    #[test]
    fn the_wrongsec_oracle_reads_two_statuses_and_no_others() {
        assert_eq!(oracle_verdict(0), Some(true));
        assert_eq!(oracle_verdict(NFS4ERR_WRONGSEC), Some(false));
        // NOENT, ACCESS, PERM, DELAY, SERVERFAULT, STALE: the COMPOUND ended
        // somewhere else.
        for status in [2, 13, 1, 10008, 10006, 70] {
            assert_eq!(oracle_verdict(status), None, "{status}");
        }
    }

    /// From the oracle, F-3.4 says what was seen and does not claim that
    /// Kerberos is absent; from a flavor list it does.
    #[test]
    fn f_3_4_from_the_oracle_does_not_claim_kerberos_is_absent() {
        let sys = [nfs_v4::SecInfoEntry { flavor: 1, gss_oid: None, gss_qop: None, gss_service: None }];
        let mut findings = Vec::new();
        emit_secinfo_findings(&sys, WRONGSEC_ORACLE, "/srv", &mut findings);
        emit_secinfo_findings(&sys, "SECINFO", "/srv", &mut findings);
        assert_eq!(findings.iter().map(|f| f.id.as_str()).collect::<Vec<_>>(), ["F-3.4", "F-3.4"]);
        assert!(findings[0].description.contains("is not known") && !findings[0].description.contains("with no RPCSEC_GSS"));
        assert!(findings[1].description.contains("with no RPCSEC_GSS (flavor 6)"));
    }

    /// A climb to the top of the pseudo-filesystem finds none of a root
    /// file system's contents, and is not an escape; the directory an export
    /// lies under cannot be the proof that one was.
    #[test]
    fn a_lookupp_climb_is_an_escape_only_onto_a_real_root() {
        assert!(!root_contents_seen(&[]));
        assert!(!root_contents_seen(&["usr/bin".to_owned()]));
        assert!(root_contents_seen(&["etc/passwd".to_owned(), "usr/bin".to_owned()]));

        assert_eq!(root_probes_for("/srv/nfs/data").len(), 5);
        let under_etc = root_probes_for("/etc/exported");
        assert_eq!(under_etc.len(), 4);
        assert!(under_etc.iter().all(|[top, _]| *top != "etc"));
        assert_eq!(root_probes_for("/var").len(), 4);
    }

    /// The three path forms are the ones RFC 2054 sec. 6.1 defines, and the
    /// evidence shows a path's bytes in a form safe to print.
    #[test]
    fn webnfs_paths_cover_every_form_of_the_rfc() {
        let paths: Vec<&[u8]> = WEBNFS_SHADOW_PATHS.iter().map(|(_, path)| *path).collect();
        assert_eq!(paths, [&b"etc/shadow"[..], b"/etc/shadow", b"\x80/etc/shadow"]);
        assert_eq!(webnfs_lookup_evidence("native", b"\x80/etc/shadow", Some((0, 42, 0o640, 1234))), "; multi-component LOOKUP '\\x80/etc/shadow' (native) succeeded: uid=0, gid=42, mode=0o640, size=1234");
        assert_eq!(webnfs_lookup_evidence("relative to the public directory", b"etc/shadow", None), "; multi-component LOOKUP 'etc/shadow' (relative to the public directory) succeeded");
    }

    fn export(path: &str, hosts: &[&str], hosts_known: bool) -> ExportEntry {
        ExportEntry { path: path.to_owned(), allowed_hosts: hosts.iter().map(|h| (*h).to_owned()).collect(), hosts_known, auth_flavors: Vec::new(), handle_hex: String::new() }
    }

    /// A listed entry: bare, or with attributes on file system `fsid`.
    fn listed(name: &str, attrs: Option<(u64, nfs_v3::FileType, u32)>) -> nfs_v3::DirEntryPlus {
        let time = nfs_v3::NfsTime { seconds: 0, nseconds: 0 };
        let attrs = attrs.map(|(fsid, file_type, mode)| nfs_v3::FileAttrs { file_type, mode, nlink: 1, uid: 0, gid: 0, size: 0, used: 0, rdev: (0, 0), fsid, fileid: 2, atime: time, mtime: time, ctime: time });
        nfs_v3::DirEntryPlus { fileid: 2, name: name.to_owned(), raw_name: name.as_bytes().to_vec(), cookie: 0, attrs, handle: None }
    }

    /// F-7.3 is an entry of the export's root on another file system. `..`
    /// can be on another one without anything being mounted inside the
    /// export, and an entry with no attributes says nothing.
    #[test]
    fn nohide_is_an_entry_on_another_file_system() {
        use nfs_v3::FileType::Directory;
        let entries = [listed(".", Some((7, Directory, 0o755))), listed("..", Some((1, Directory, 0o755))), listed("plain", Some((7, Directory, 0o755))), listed("bare", None), listed("mnt", Some((9, Directory, 0o755)))];
        let mut findings = Vec::new();
        check_nohide(7, &entries, "/srv", &mut findings);
        assert_eq!(findings.len(), 1);
        assert_eq!((findings[0].id.as_str(), findings[0].export.as_deref()), ("F-7.3", Some("/srv")));
        assert_eq!(findings[0].evidence, r#"sub_mounts=["mnt"]"#);

        let mut findings = Vec::new();
        check_nohide(7, &entries[..4], "/srv", &mut findings);
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn a_world_writable_directory_is_a_symlink_precondition() {
        use nfs_v3::FileType::{Directory, Regular};
        let entries = [listed(".", Some((7, Directory, 0o777))), listed("tmp", Some((7, Directory, 0o1777))), listed("file", Some((7, Regular, 0o666))), listed("closed", Some((7, Directory, 0o755))), listed("bare", None)];
        let mut findings = Vec::new();
        check_symlink_preconditions(&entries, "/srv", &mut findings);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].id, "F-4.4");
        assert!(findings[0].evidence.starts_with("path=/srv/tmp mode=1777"), "{}", findings[0].evidence);
    }

    /// A dump written before `untested` existed still loads, and a result
    /// with nothing untested does not grow a field.
    #[test]
    fn untested_checks_round_trip_through_json() {
        let mut result = AnalysisResult { host: "h".to_owned(), timestamp: "t".to_owned(), os_guess: None, impl_fingerprint: None, nfs_versions: Vec::new(), exports: Vec::new(), findings: Vec::new(), write_probes: None, untested: Vec::new() };
        let bare = serde_json::to_string(&result).expect("serialize");
        assert!(!bare.contains("untested"), "{bare}");
        assert_eq!(serde_json::from_str::<AnalysisResult>(&bare).expect("an older dump").untested, Vec::new());

        result.untested.push(Untested::new("F-7.3", "/srv", "the export root could not be listed: NFS3ERR_ACCES: permission denied"));
        let dump = serde_json::to_string(&result).expect("serialize");
        let back: AnalysisResult = serde_json::from_str(&dump).expect("deserialize");
        assert_eq!(back.untested, result.untested);
        assert_eq!(back.untested_lines(), ["F-7.3 on /srv: the export root could not be listed: NFS3ERR_ACCES: permission denied"]);

        // One reason that stops two checks on five exports is one line.
        result.untested.clear();
        for export in ["/a", "/b", "/c", "/d", "/e"] {
            for id in ROOT_LISTING_CHECKS {
                result.untested.push(Untested::new(id, export, "needs an NFSv3 handle"));
            }
        }
        result.untested.push(Untested::new("F-7.3", "/f", "another reason"));
        assert_eq!(result.untested_lines(), ["F-7.3 on /f: another reason", "F-4.4, F-7.3 on /a, /b, /c and 2 more: needs an NFSv3 handle"]);
    }

    fn f71_paths(exports: &[ExportEntry]) -> Vec<String> {
        let mut findings = Vec::new();
        check_export_acls(exports, &mut findings, &mut Vec::new());
        findings.iter().filter(|f| f.id == "F-7.1").filter_map(|f| f.export.clone()).collect()
    }

    /// An export found through the NFSv4 pseudo-FS has no host list on the
    /// wire; only a MOUNT EXPORT list that is empty or a wildcard is F-7.1.
    /// Climbing from /srv/nfs/public, each level drops the export's own
    /// component: the pseudo-root's "srv" is an ancestor, not a sibling.
    #[test]
    fn f212_siblings_exclude_the_exports_own_ancestors() {
        let comps = ["srv", "nfs", "public"];
        let names = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let root = names(&[".", "..", "srv"]);
        assert_eq!(siblings_at_level(&comps, 0, &root), Vec::<(&str, String)>::new());
        let nfs = names(&["public", "private"]);
        assert_eq!(siblings_at_level(&comps, 2, &nfs), vec![("private", "/srv/nfs/private".to_owned())]);
        let root2 = names(&["srv", "home"]);
        assert_eq!(siblings_at_level(&comps, 0, &root2), vec![("home", "/home".to_owned())]);
    }

    #[test]
    fn f71_needs_a_host_list_from_mount() {
        let exports = [export("/v4only", &[], false), export("/open", &[], true), export("/star", &["*"], true), export("/lan", &["10.0.0.0/24"], true)];
        assert_eq!(f71_paths(&exports), vec!["/open".to_owned(), "/star".to_owned()]);
    }

    // --- Checks that reach no verdict ---

    fn empty_result() -> AnalysisResult {
        AnalysisResult { host: "h".to_owned(), timestamp: "t".to_owned(), os_guess: None, impl_fingerprint: None, nfs_versions: Vec::new(), exports: Vec::new(), findings: Vec::new(), write_probes: None, untested: Vec::new() }
    }

    /// An analyzed export with the given auth flavors, as F-3.1 reads them.
    fn analyzed(path: &str, auth_methods: &[&str]) -> ExportAnalysis {
        ExportAnalysis {
            path: path.to_owned(),
            allowed_hosts: Vec::new(),
            hosts_known: true,
            auth_methods: auth_methods.iter().map(|m| (*m).to_owned()).collect(),
            writable: false,
            no_root_squash: None,
            escape_possible: false,
            file_handle: String::new(),
            file_access_tests: Vec::new(),
            nfs4_acls: Vec::new(),
        }
    }

    fn timed_out() -> RpcError {
        RpcError::Io(std::io::Error::from(std::io::ErrorKind::TimedOut))
    }

    /// A COMPOUND reply whose operations ran with these statuses, the last
    /// of them the reply's own.
    fn compound(statuses: &[u32]) -> nfs_v4::CompoundRes {
        let results = statuses.iter().map(|&status| nfs_v4::ResOp { op_code: 0, status, data: nfs_v4::ResOpData::None }).collect();
        nfs_v4::CompoundRes { status: statuses.last().copied().unwrap_or(0), tag: String::new(), results }
    }

    /// A record of the host names no export, in the list and in the dump,
    /// and stays apart from a record of an export that has the same reason.
    #[test]
    fn host_and_export_records_print_apart() {
        let mut result = empty_result();
        not_tested(&mut result.untested, &["F-5.3", "F-3.2"], None, "the portmapper's service list could not be read: timed out");
        not_tested(&mut result.untested, &["F-4.5", "F-5.13"], Some("/srv"), "the NFSv4 connection got no answer in time");
        not_tested(&mut result.untested, &["F-3.5"], None, "the NFSv4 connection got no answer in time");

        assert_eq!(result.untested[0], Untested { id: "F-5.3".to_owned(), export: None, reason: "the portmapper's service list could not be read: timed out".to_owned() });
        assert_eq!(result.untested[2], Untested::new("F-4.5", "/srv", "the NFSv4 connection got no answer in time"));
        assert_eq!(result.untested_lines(), ["F-3.5: the NFSv4 connection got no answer in time", "F-4.5, F-5.13 on /srv: the NFSv4 connection got no answer in time", "F-3.2, F-5.3: the portmapper's service list could not be read: timed out"]);

        let host_record = serde_json::to_string(&result.untested[0]).expect("serialize");
        assert!(!host_record.contains("export"), "{host_record}");
        let dump = serde_json::to_string(&result).expect("serialize");
        assert_eq!(serde_json::from_str::<AnalysisResult>(&dump).expect("deserialize").untested, result.untested);
    }

    /// Only what was recorded since the mark is taken back, and only the
    /// findings another source has judged.
    #[test]
    fn forget_takes_back_what_another_source_has_judged() {
        let mut untested = vec![Untested::new("F-1.7", "/a", "earlier")];
        let mark = untested.len();
        not_tested(&mut untested, &SECINFO_CHECKS, Some("/b"), "SECINFO failed");
        forget(&mut untested, mark, &MOUNT_FLAVOR_CHECKS);
        assert_eq!(untested, [Untested::new("F-1.7", "/a", "earlier"), Untested::new("F-3.4", "/b", "SECINFO failed")]);
    }

    /// What an export without an NFSv3 handle loses depends on what was
    /// asked for and on what the server speaks.
    #[test]
    fn an_export_without_a_v3_handle_loses_the_v3_checks() {
        // --skip-mountd on any server: the findings about the export only.
        assert_eq!(lost_without_v3_handle(false, false, false, true, true, false), V3_HANDLE_CHECKS);
        let asked = lost_without_v3_handle(true, true, false, true, true, false);
        assert!(["F-1.3", "F-1.2", "F-4.1", "F-7.5"].iter().all(|id| asked.contains(id)), "{asked:?}");
        assert!(!asked.contains(&"F-1.1") && !asked.contains(&"F-5.6"), "{asked:?}");

        // A server that speaks NFSv3 and NFSv4: SECINFO stands in for
        // MOUNT's flavor list, and F-1.8 needs a handle MOUNT gave.
        let both = lost_without_v3_handle(true, false, true, true, true, false);
        assert!(["F-1.1", "F-5.6", "F-5.8", "F-5.17", "F-7.2", "F-5.15"].iter().all(|id| both.contains(id)), "{both:?}");
        assert!(!both.contains(&"F-1.7") && !both.contains(&"F-1.8") && !both.contains(&"F-4.1"), "{both:?}");

        // NFSv3 alone, the portmapper skipped, a handle NFSv3 would not take.
        let v3_only = lost_without_v3_handle(false, false, true, false, false, true);
        assert!(["F-1.7", "F-3.7", "F-3.9", "F-1.8"].iter().all(|id| v3_only.contains(id)), "{v3_only:?}");
        assert!(!v3_only.contains(&"F-5.15") && !v3_only.contains(&"F-1.3") && !v3_only.contains(&"F-5.6"), "{v3_only:?}");
    }

    /// With no handle at all the handle checks are lost on any server, and
    /// the NFSv4 checks on one that speaks NFSv4.
    #[test]
    fn an_export_without_any_handle_loses_the_handle_checks() {
        let mut untested = Vec::new();
        no_file_handle(&mut untested, "/x", false, "the NFSv4 connection failed: refused");
        assert_eq!(untested.iter().map(|u| u.id.as_str()).collect::<Vec<_>>(), HANDLE_CHECKS);
        assert!(untested.iter().all(|u| u.export.as_deref() == Some("/x") && u.reason == "no file handle was obtained for this export"), "{untested:?}");

        no_file_handle(&mut untested, "/x", true, "the export could not be looked up over NFSv4: NFS4ERR_NOENT");
        let over_v4: Vec<&str> = untested.iter().filter(|u| u.reason.ends_with("NFS4ERR_NOENT")).map(|u| u.id.as_str()).collect();
        assert_eq!(over_v4, NFS4_EXPORT_CHECKS);
    }

    /// An error is recorded with its causes on one line, whatever its
    /// context messages hold.
    #[test]
    fn an_error_is_recorded_with_its_causes_on_one_line() {
        let e = anyhow::Error::new(std::io::Error::other("no route")).context("portmapper unavailable\n  portmapper error: connect");
        assert_eq!(causes(&e), "portmapper unavailable portmapper error: connect: no route");
        assert_eq!(causes(&std::io::Error::other("plain")), "plain");
    }

    /// A call with a time limit ends in a value, a failure, or no answer.
    #[tokio::test]
    async fn a_timed_call_says_how_it_ended() {
        let answered: Result<Result<u8, std::io::Error>, _> = tokio::time::timeout(std::time::Duration::from_secs(5), async { Ok(7) }).await;
        assert_eq!(in_time(answered, "SECINFO"), Ok(7));

        let failed: Result<anyhow::Result<u8>, _> = tokio::time::timeout(std::time::Duration::from_secs(5), async { Err(anyhow::Error::new(std::io::Error::other("reset")).context("NFSv4 COMPOUND")) }).await;
        assert_eq!(in_time(failed, "SECINFO"), Err("SECINFO failed: NFSv4 COMPOUND: reset".to_owned()));

        let silent: Result<Result<u8, std::io::Error>, _> = tokio::time::timeout(std::time::Duration::ZERO, std::future::pending()).await;
        assert_eq!(in_time(silent, "the NFSv4 connection"), Err("the NFSv4 connection got no answer in time".to_owned()));
    }

    /// The server turning a call down is an answer; a call with no reply,
    /// or a status for trouble of the server's own, is not.
    #[test]
    fn a_refusal_answers_and_a_lost_call_does_not() {
        use nfs_v2::Nfs2Error;
        use nfs_v2::wire::Nfs2Stat;
        use onc_rpc_client::rpc::auth_stat;

        for refused in [RpcError::Auth(auth_stat::AUTH_TOOWEAK), RpcError::ProgUnavail, RpcError::ProgMismatch { low: 4, high: 4 }, RpcError::ProcUnavail, RpcError::GarbageArgs] {
            assert!(rpc_refused(&refused), "{refused}");
            assert_eq!(v3_no_answer(&Nfs3Fault::Rpc(refused)), None);
        }
        for lost in [timed_out(), RpcError::SystemErr, RpcError::UnexpectedXid, RpcError::RpcMismatch { low: 2, high: 2 }] {
            assert!(!rpc_refused(&lost), "{lost}");
        }
        assert_eq!(v3_no_answer(&Nfs3Fault::Rpc(RpcError::SystemErr)), Some("System error".to_owned()));
        assert!(v3_no_answer(&Nfs3Fault::Rpc(timed_out())).is_some());

        for decided in [Nfs3Error::Acces, Nfs3Error::Perm, Nfs3Error::Stale, Nfs3Error::BadHandle, Nfs3Error::NotSupp] {
            assert_eq!(v3_no_answer(&Nfs3Fault::Status(decided)), None, "{decided}");
        }
        assert_eq!(v3_no_answer(&Nfs3Fault::Status(Nfs3Error::Jukebox)), Some("NFS3ERR_JUKEBOX: resource temporarily unavailable".to_owned()));
        assert!(v3_no_answer(&Nfs3Fault::Status(Nfs3Error::Io)).is_some() && v3_no_answer(&Nfs3Fault::Status(Nfs3Error::ServerFault)).is_some());

        assert_eq!(v2_no_answer(&Nfs2Error::Status(Nfs2Stat::Acces)), None);
        assert_eq!(v2_no_answer(&Nfs2Error::Rpc(RpcError::GarbageArgs)), None);
        assert_eq!(v2_no_answer(&Nfs2Error::Status(Nfs2Stat::Io)), Some("NFSv2 error: NFSERR_IO".to_owned()));
        assert!(v2_no_answer(&Nfs2Error::Rpc(timed_out())).is_some());
    }

    #[test]
    fn an_nfs3_status_is_named_and_trouble_is_told_from_a_decision() {
        assert_eq!(v3_status(nfsstat3::NFS3ERR_ACCES), "NFS3ERR_ACCES: permission denied");
        assert_eq!(troubled(nfsstat3::NFS3ERR_SERVERFAULT), Some(Nfs3Error::ServerFault));
        assert_eq!(troubled(nfsstat3::NFS3ERR_JUKEBOX), Some(Nfs3Error::Jukebox));
        assert_eq!(troubled(nfsstat3::NFS3ERR_ACCES), None);
        assert_eq!(troubled(nfsstat3::NFS3ERR_NOENT), None);
        assert_eq!(troubled(nfsstat3::NFS3_OK), None);
    }

    /// A COMPOUND that fails on its way to the export has not asked its
    /// question; one that fails at the question has the server's answer,
    /// unless the status reports trouble of the server's own.
    #[test]
    fn a_compound_answers_only_from_its_question() {
        // RFC 7530 sec. 13.1: NFS4ERR_NOENT 2, NFS4ERR_ACCESS 13,
        // NFS4ERR_NOTSUPP 10004, NFS4ERR_DELAY 10008, NFS4ERR_WRONGSEC 10016.
        // PUTROOTFH, LOOKUP, GETATTR: the LOOKUP fails.
        assert_eq!(nfs4_no_answer(&compound(&[0, 2]), 3, 1), Some("the export could not be looked up over NFSv4: NFS4ERR_NOENT".to_owned()));
        assert_eq!(nfs4_no_answer(&compound(&[0, 10_016]), 3, 1), Some("the export could not be looked up over NFSv4: NFS4ERR_WRONGSEC".to_owned()));
        // The GETATTR is refused.
        assert_eq!(nfs4_no_answer(&compound(&[0, 0, 13]), 3, 1), None);
        // PUTROOTFH, LOOKUP, OPENATTR, READDIR: no named attributes.
        assert_eq!(nfs4_no_answer(&compound(&[0, 0, 10_004]), 4, 2), None);
        assert_eq!(nfs4_no_answer(&compound(&[0, 0, 0, 13]), 4, 2), None);
        assert_eq!(nfs4_no_answer(&compound(&[0, 2]), 4, 2), Some("the export could not be looked up over NFSv4: NFS4ERR_NOENT".to_owned()));
        // Trouble of the server's own is no answer wherever it comes.
        assert_eq!(nfs4_no_answer(&compound(&[0, 0, 10_008]), 3, 1), Some("the server answered NFS4ERR_DELAY".to_owned()));
        // An export at the root: PUTROOTFH, GETATTR.
        assert_eq!(nfs4_no_answer(&compound(&[10_016]), 2, 1), Some("the export could not be looked up over NFSv4: NFS4ERR_WRONGSEC".to_owned()));
        assert_eq!(nfs4_no_answer(&compound(&[0, 13]), 2, 1), None);
    }

    /// A portmapper that refuses the connection and has never answered is
    /// a host without one. Any other failure is a check without a verdict.
    #[test]
    fn a_refused_portmapper_that_never_answered_is_no_portmapper() {
        let failed = |kind: std::io::ErrorKind| anyhow::Error::new(std::io::Error::from(kind)).context("connect to portmapper");
        assert_eq!(portmapper_gap(&failed(std::io::ErrorKind::ConnectionRefused), false, PORTMAPPER_LIST_UNREAD), None);
        assert_eq!(portmapper_gap(&failed(std::io::ErrorKind::ConnectionRefused), true, PORTMAPPER_LIST_UNREAD), Some("the portmapper's service list could not be read: connect to portmapper: connection refused".to_owned()));
        assert_eq!(portmapper_gap(&failed(std::io::ErrorKind::TimedOut), false, PORTMAPPER_LIST_UNREAD), Some("the portmapper's service list could not be read: connect to portmapper: timed out".to_owned()));
        // A DUMP that fails after the connection was made.
        let dump = anyhow::Error::new(RpcError::Io(std::io::Error::from(std::io::ErrorKind::UnexpectedEof))).context("PMAPPROC_DUMP");
        assert!(portmapper_gap(&dump, false, PORTMAPPER_LIST_UNREAD).is_some());
    }

    /// Only the server refusing the mount shows the `secure` option.
    #[test]
    fn a_mount_is_refused_only_by_a_permission_status_or_a_rejected_credential() {
        use nfs_mount::MountError;
        use nfs_mount::wire::mountstat3;
        use onc_rpc_client::rpc::auth_stat;

        let mnt = |e: MountError<RpcError>| anyhow::Error::new(e).context("MNT /srv (unprivileged)");
        assert!(mount_refused(&mnt(MountError::Status(mountstat3::MNT3ERR_ACCES))));
        assert!(mount_refused(&mnt(MountError::Status(mountstat3::MNT3ERR_PERM))));
        assert!(mount_refused(&mnt(MountError::Rpc(RpcError::Auth(auth_stat::AUTH_TOOWEAK)))));
        assert!(!mount_refused(&mnt(MountError::Status(mountstat3::MNT3ERR_NOENT))));
        assert!(!mount_refused(&mnt(MountError::Status(mountstat3::MNT3ERR_SERVERFAULT))));
        assert!(!mount_refused(&mnt(MountError::Rpc(timed_out()))));
        // The source port could not be bound: no MNT was sent.
        assert!(!mount_refused(&anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::AddrInUse)).context("connect to mountd from unprivileged port")));
    }

    /// No exports is a gap only when a list that should exist was not read.
    #[test]
    fn an_empty_export_list_is_a_gap_only_when_a_list_went_unread() {
        let mount_failed = || Some(Err("MNTPROC_EXPORT v3: timed out".to_owned()));
        let walk_failed = || Some("the NFSv4 connection got no answer in time".to_owned());

        // MOUNT answered: the server exports nothing.
        assert_eq!(export_list_gap(&[3, 4], Some(Ok(())), walk_failed()), None);
        // NFSv3 is served, so there is a MOUNT service, and it did not answer.
        assert_eq!(export_list_gap(&[3, 4], mount_failed(), None), Some("no export was analyzed: MOUNT EXPORT failed: MNTPROC_EXPORT v3: timed out".to_owned()));
        assert_eq!(export_list_gap(&[2], mount_failed(), walk_failed()), Some("no export was analyzed: MOUNT EXPORT failed: MNTPROC_EXPORT v3: timed out".to_owned()));
        // NFSv4 alone: MOUNT may not exist, and the walk is the only source.
        assert_eq!(export_list_gap(&[4], mount_failed(), None), None);
        assert_eq!(export_list_gap(&[4], mount_failed(), walk_failed()), Some("no export was analyzed: the NFSv4 namespace could not be walked: the NFSv4 connection got no answer in time".to_owned()));
        // --skip-mountd.
        assert_eq!(export_list_gap(&[3, 4], None, walk_failed()), Some("no export was analyzed: the NFSv4 namespace could not be walked: the NFSv4 connection got no answer in time".to_owned()));
        assert_eq!(export_list_gap(&[3], None, walk_failed()), None);
        // Nothing on the host spoke NFS.
        assert_eq!(export_list_gap(&[], mount_failed(), walk_failed()), None);
    }

    /// An export whose host list was never seen is not judged, and says so.
    #[test]
    fn an_export_found_through_nfs4_has_its_host_list_untested() {
        let mut findings = Vec::new();
        let mut untested = Vec::new();
        check_export_acls(&[export("/v4only", &[], false), export("/open", &[], true)], &mut findings, &mut untested);
        assert_eq!(findings.iter().map(|f| (f.id.as_str(), f.export.as_deref())).collect::<Vec<_>>(), [("F-7.1", Some("/open"))]);
        assert_eq!(untested.iter().map(|u| (u.id.as_str(), u.export.as_deref())).collect::<Vec<_>>(), [("F-7.1", Some("/v4only")), ("F-7.7", Some("/v4only"))]);
    }

    /// F-3.1 goes by MOUNT's flavor lists: with none, on a host that spoke
    /// NFS, it has no evidence either way.
    #[test]
    fn plaintext_transport_is_untested_without_a_flavor_list() {
        let run = |exports: &[ExportAnalysis], nfs_seen: bool| {
            let (mut findings, mut untested) = (Vec::new(), Vec::new());
            check_plaintext_transport(exports, nfs_seen, &mut findings, &mut untested);
            (findings.len(), untested)
        };
        let no_flavors = [Untested { id: "F-3.1".to_owned(), export: None, reason: "no export's auth flavors were learned from MOUNT".to_owned() }];
        assert_eq!(run(&[], true), (0, no_flavors.to_vec()));
        assert_eq!(run(&[analyzed("/a", &[])], true), (0, no_flavors.to_vec()));
        assert_eq!(run(&[], false), (0, Vec::new()));
        // A list was read: found, or ruled out.
        assert_eq!(run(&[analyzed("/a", &["AUTH_SYS"])], true), (1, Vec::new()));
        assert_eq!(run(&[analyzed("/a", &["RPCSEC_GSS(krb5p)"]), analyzed("/b", &[])], true), (0, Vec::new()));
    }

    /// F-5.9 goes by the null-filename fingerprint: a probe that was not
    /// sent, or showed nothing, has not said what the server is.
    #[test]
    fn execute_implies_read_is_untested_without_a_fingerprint() {
        let run = |fingerprint: Option<&str>, nfs_seen: bool| {
            let (mut findings, mut untested) = (Vec::new(), Vec::new());
            check_execute_implies_read(fingerprint, nfs_seen, &mut findings, &mut untested);
            (findings.len(), untested.iter().map(|u: &Untested| (u.id.clone(), u.export.clone(), u.reason.clone())).collect::<Vec<_>>())
        };
        assert_eq!(run(Some("Linux knfsd (null-filename -> GARBAGE_ARGS)"), true), (1, Vec::new()));
        assert_eq!(run(Some("Spec-conformant (null-filename -> NFS3ERR_ACCES)"), true), (0, Vec::new()));
        assert_eq!(run(None, false), (0, Vec::new()));
        assert_eq!(run(None, true), (0, vec![("F-5.9".to_owned(), None, "the null-filename LOOKUP that identifies Linux knfsd was not sent: no export gave a file handle".to_owned())]));
        let indeterminate = format!("{INDETERMINATE} (timed out)");
        assert_eq!(run(Some(&indeterminate), true), (0, vec![("F-5.9".to_owned(), None, "the null-filename LOOKUP that identifies Linux knfsd reached no verdict: Indeterminate (timed out)".to_owned())]));
    }

    /// Every finding ID this file names in a string of its own is one a
    /// `FindingSpec` carries: a mistyped ID in a record would name a finding
    /// the analyzer never raises.
    #[test]
    fn every_recorded_id_is_one_the_analyzer_raises() {
        fn is_id(text: &&str) -> bool {
            text.strip_prefix("F-").is_some_and(|number| !number.is_empty() && number.chars().all(|c| c.is_ascii_digit() || c == '.'))
        }
        let source = include_str!("analyzer.rs");
        let raised: std::collections::BTreeSet<&str> = source.split("id: \"").skip(1).filter_map(|rest| rest.split('"').next()).filter(is_id).collect();
        let named: std::collections::BTreeSet<&str> = source.split('"').filter(is_id).collect();
        assert!(raised.len() > 40, "{raised:?}");
        assert_eq!(named.difference(&raised).collect::<Vec<_>>(), Vec::<&&str>::new());
    }
}
