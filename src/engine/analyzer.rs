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
        let mut by_reason: BTreeMap<&str, (BTreeSet<&str>, BTreeSet<&str>)> = BTreeMap::new();
        for u in &self.untested {
            let (ids, exports) = by_reason.entry(u.reason.as_str()).or_default();
            let _ = ids.insert(u.id.as_str());
            if let Some(export) = &u.export {
                let _ = exports.insert(export.as_str());
            }
        }
        by_reason
            .into_iter()
            .map(|(reason, (ids, exports))| {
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
        let mut nfs_versions = if self.net.skip_rpc { probe_nfs_versions_direct(addr, nfs_port, self.net.proxy.as_deref(), &self.stealth, self.probe_timeout()).await } else { self.portmap.detect_nfs_versions(addr).await.unwrap_or_default() };
        // When the portmapper is unreachable (e.g. EFS: port 111 closed) but
        // port 2049 is open, the version list may be empty.  Probe NFSv4
        // directly so the later flat-namespace check and v4 fallback work.
        if nfs_versions.is_empty() && !self.net.skip_rpc && crate::cli::shell::verify_nfs_version_tcp(addr.ip(), nfs_port, 4, self.probe_timeout(), self.net.proxy.as_deref()).await {
            nfs_versions.push(4);
        }
        let version_strings: Vec<String> = nfs_versions.iter().map(|v| format!("NFSv{v}")).collect();

        // Global checks that don't need a mounted export.
        check_v2_downgrade(&nfs_versions, &mut findings);
        if !self.net.skip_rpc {
            run_nis_check(&self.portmap, addr, &mut findings).await;
            run_amplification_check(&self.portmap, addr, &mut findings).await;
        }
        check_webnfs_public_handle(addr, nfs_port, &nfs_versions, &mut findings, self.net.proxy.as_deref(), &self.hostname, &self.stealth, self.probe_timeout()).await;
        check_auth_tls(addr, nfs_port, &mut findings, self.net.proxy.as_deref(), &self.stealth, self.probe_timeout()).await;

        // EXCHANGE_ID fingerprint: most authoritative source of server identity.
        // Runs before per-export checks because it needs no MOUNT and works even
        // when all exports deny access. Overrides the null-filename behavioral
        // probe when the server supports NFSv4.1.
        let exchange_id_fp = probe_exchange_id(addr, nfs_port, self.net.proxy.as_deref(), &self.stealth, self.probe_timeout()).await;

        // NFSv4.1 pNFS topology probe: EXCHANGE_ID + conditional GETDEVICELIST.
        probe_pnfs_topology(addr, nfs_port, &mut findings, self.net.proxy.as_deref(), &self.stealth, self.probe_timeout()).await;

        // Per-export checks. Try MOUNT v3 EXPORT first; fall back to MOUNT v1
        // EXPORT when v3 is unavailable (e.g., mountd -N 3).
        // --skip-mountd goes straight to the NFSv4 pseudo-filesystem walk.
        let mut exports = if self.skip_mountd { Vec::new() } else { self.mount.list_exports(addr).await.unwrap_or_default() };
        if exports.is_empty() && !self.skip_mountd {
            exports = self.mount.list_exports_v1(addr).await.unwrap_or_default();
        }
        // NFSv4-only servers have no MOUNT protocol. Discover exports by
        // walking the pseudo-filesystem and detecting fsid boundaries.
        if exports.is_empty() {
            exports = discover_v4_exports(addr, nfs_port, self.net.proxy.as_deref(), &self.hostname, &self.stealth, self.probe_timeout()).await;
        }
        // Flat-namespace servers (Amazon EFS, some appliances): the pseudo-root
        // IS the real filesystem — no fsid boundaries, no child exports.  When
        // the walk returns nothing but the server answers NFSv4, synthesize a
        // single "/" export so the per-export checks have something to test.
        if exports.is_empty()
            && nfs_versions.contains(&4)
            && let Some(root_export) = probe_v4_flat_namespace(addr, nfs_port, self.net.proxy.as_deref(), &self.hostname, &self.stealth, self.probe_timeout()).await
        {
            tracing::info!("NFSv4 flat namespace detected -- treating root as a single export");
            exports.push(root_export);
        }
        check_export_acls(&exports, &mut findings);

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
            let ea = self.analyze_export(config, addr, entry, &mut findings, &mut untested).await;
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
        check_plaintext_transport(&export_analyses, &mut findings);

        // Linux knfsd execute-implies-read: nfsd_permission() unconditionally adds
        // NFSD_MAY_OWNER_OVERRIDE to every file-open check, which falls back to
        // MAY_EXEC when READ is denied on a regular file (C702 sec. 12.3.3). Files
        // with mode 0111 (execute-only) are therefore readable via NFS by anyone
        // with execute permission. Emit once per host when Linux knfsd is detected.
        check_execute_implies_read(null_filename_fp.as_deref(), &mut findings);

        // OS guess from first valid handle.
        let os_guess = export_analyses.iter().find_map(|ea| if ea.file_handle.is_empty() { None } else { FileHandle::from_hex(&ea.file_handle).ok() });
        let os_string = os_guess.map(|fh| check_os_fingerprint(&fh, &nfs_versions));

        Ok(AnalysisResult { host: config.host.clone(), timestamp, os_guess: os_string, impl_fingerprint, nfs_versions: version_strings, exports: export_analyses, findings, write_probes: Some(self.allow_write), untested })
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
    async fn analyze_export(&self, config: &AnalyzeConfig, addr: SocketAddr, entry: &ExportEntry, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>) -> ExportAnalysis {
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
            untested.extend(V3_ONLY_CHECKS.iter().map(|id| Untested::new(id, &entry.path, "needs an NFSv3 handle, and none was obtained for this export")));
            self.analyze_export_v4_fallback(config, addr, entry, findings, untested, &mut ea).await;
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
            untested.extend(V3_ONLY_CHECKS.iter().map(|id| Untested::new(id, &entry.path, "needs an NFSv3 handle, and none was obtained for this export")));
            self.analyze_export_v4_fallback(config, addr, entry, findings, untested, &mut ea).await;
            return ea;
        };

        let fh = best.variant.handle.clone();
        tracing::debug!(export = %entry.path, variant = %best.variant.label, "Using handle variant for analysis");
        ea.file_handle = fh.to_hex();
        ea.auth_methods = probe.auth_flavors.iter().map(|&f| crate::proto::auth::flavor_name(f)).collect();

        let nfs_port = self.net.nfs_port.unwrap_or(2049);
        check_auth_methods(&entry.path, &probe.auth_flavors, findings);
        // NFSv4 probes: SECINFO, per-path SECINFO, SEC_LABEL, xattrs, LOOKUPP, cross-export.
        run_nfs4_export_checks(addr, nfs_port, &entry.path, findings, self.net.proxy.as_deref(), &self.hostname, &self.stealth, self.probe_timeout()).await;
        run_handle_checks(addr, nfs_port, &fh, &entry.path, findings, self.net.proxy.as_deref(), &self.hostname, &self.stealth, self.probe_timeout()).await;

        // PATHCONF: case-insensitive detection (Windows/NTFS fingerprint) and
        // unrestricted chown detection (ownership hijacking).
        check_pathconf(&export_nfs3, &fh, &entry.path, findings).await;

        // FSINFO: time_delta (non-Linux fingerprint) and properties bitmask.
        check_fsinfo_properties(&export_nfs3, &fh, &entry.path, findings).await;

        // FSSTAT: disk capacity and inode pressure.
        check_fsstat_capacity(&export_nfs3, &fh, &entry.path, findings).await;

        // Silly-rename detection: .nfs<hex> files indicate open-unlinked files.
        check_silly_renames(&export_nfs3, &fh, &entry.path, findings).await;

        // Write verifier stability (reboot oracle): zero-count COMMIT returns
        // the server's writeverf3 at no I/O cost. Two matching probes confirm
        // the server has been up continuously; a mismatch means a reboot (or
        // volatile-cache discard) occurred between probes.
        check_write_verifier(&export_nfs3, &fh, &entry.path, findings).await;

        // AUTH_NONE metadata leak: check if the server allows unauthenticated
        // GETATTR on the export root handle (RFC 2623 S2.3.2 automounter support).
        check_auth_none_leak(addr, nfs_port, &fh, &entry.path, findings, self.net.proxy.as_deref(), &self.stealth, self.probe_timeout()).await;

        // AUTH_TOOWEAK oracle: probe whether the server enforces stronger auth than
        // AUTH_SYS at the NFS operation level (even though MOUNT accepted AUTH_SYS).
        check_auth_tooweak(&export_nfs3, &fh, &entry.path, findings).await;

        // RQUOTA UID enumeration (F-5.15).
        check_rquota((!self.net.skip_rpc).then_some(&self.portmap), addr, &entry.path, findings, self.net.proxy.as_deref(), &self.hostname, &self.stealth, self.probe_timeout()).await;

        // Export escape check (F-2.x). Capture the confirmed escape handle so the
        // --test-read probes below can walk from the filesystem root.
        let escape_fh = check_escape(&export_nfs3, &fh, &entry.path, findings, untested).await;
        ea.escape_possible = escape_fh.is_some();

        // BTRFS subvolume escape (F-2.4)  --  if handle fingerprints as BTRFS.
        check_btrfs_escape(&export_nfs3, &fh, &entry.path, findings).await;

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
            let squash_anon_uid = check_squash_config(&export_nfs3, &fh, &entry.path, findings).await;
            check_no_root_squash(&export_nfs3, &fh, &entry.path, squash_anon_uid, findings).await;
        }

        // `insecure` export option (F-7.2): probe by issuing MNT from an unprivileged
        // source port (>= 1024). If the server accepts, the `insecure` option is active.
        check_insecure_port(&self.mount, addr, &entry.path, findings, self.net.proxy.as_deref()).await;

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
        for path in &config.test_paths {
            // Aggregate every credential that read this path into ONE F-1.3 finding
            // rather than emitting a near-identical finding per GID -- the default
            // gids=[0,42,15] previously produced three duplicates for one readable
            // file. The dedup unit is (export, path).
            let mut readable_creds: Vec<String> = Vec::new();
            let mut first_preview: Option<String> = None;
            for &uid in &config.test_uids {
                for &gid in &config.test_gids {
                    let (test, leaks) = probe_file_access(&export_nfs3, probe_root, path, uid, gid, via_escape).await;
                    if test.readable {
                        readable_creds.push(format!("uid={uid} gid={gid}"));
                        if first_preview.is_none() {
                            first_preview.clone_from(&test.preview);
                        }
                    }
                    ea.file_access_tests.push(test);
                    all_metadata_leaks.extend(leaks);
                }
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

        ea
    }

    /// Fallback analysis path when NFSv3 MOUNT fails but NFSv4 may work.
    ///
    /// Navigates into the export via NFSv4 PUTROOTFH + LOOKUP chain, then
    /// runs the checks that work with raw file handles (escape, handle
    /// analysis, `NFS_ACL`, SECINFO). Write tests (squash probes) are skipped
    /// because they require NFSv3 create/unlink.
    async fn analyze_export_v4_fallback(&self, _config: &AnalyzeConfig, addr: SocketAddr, entry: &ExportEntry, findings: &mut Vec<Finding>, untested: &mut Vec<Untested>, ea: &mut ExportAnalysis) {
        use crate::proto::nfs4::compound::Nfs4DirectClient;
        use crate::proto::nfs4::types::{ArgOp, ResOpData};

        let nfs_port = self.net.nfs_port.unwrap_or(2049);
        let nfs_addr = SocketAddr::new(addr.ip(), nfs_port);
        let Ok(mut client) = Nfs4DirectClient::connect_with_auth_proxy(nfs_addr, 0, 0, &self.hostname, self.net.proxy.as_deref()).await else {
            tracing::debug!(export = %entry.path, "NFSv4 fallback: connect failed");
            return;
        };
        client = client.with_stealth(self.stealth.clone());

        let components: Vec<&str> = entry.path.trim_start_matches('/').split('/').filter(|c| !c.is_empty()).collect();
        let v4_fh = if components.is_empty() {
            client.get_root_fh().await.ok()
        } else {
            let mut ops = Vec::with_capacity(components.len() + 2);
            ops.push(ArgOp::Putrootfh);
            for &c in &components {
                ops.push(ArgOp::Lookup(c.as_bytes().to_vec()));
            }
            ops.push(ArgOp::Getfh);
            match client.compound(ops).await {
                Ok(res) if res.status == 0 => res.results.iter().find_map(|op| if let ResOpData::Fh(fh) = &op.data { Some(fh.clone()) } else { None }),
                _ => None,
            }
        };

        let Some(v4_fh_bytes) = v4_fh else {
            tracing::debug!(export = %entry.path, "NFSv4 fallback: LOOKUP failed");
            return;
        };

        let fh = FileHandle::from_bytes(&v4_fh_bytes);
        ea.file_handle = fh.to_hex();
        tracing::info!(export = %entry.path, fh_len = v4_fh_bytes.len(), "NFSv4 fallback: acquired handle via LOOKUP");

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
        run_handle_checks(addr, nfs_port, &fh, &entry.path, findings, self.net.proxy.as_deref(), &self.hostname, &self.stealth, self.probe_timeout()).await;

        // NFSv4-specific checks (SECINFO, LOOKUPP, cross-export).
        run_nfs4_export_checks(addr, nfs_port, &entry.path, findings, self.net.proxy.as_deref(), &self.hostname, &self.stealth, self.probe_timeout()).await;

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

    let Ok(mut client) = Nfs4DirectClient::connect_with_auth_proxy(addr, 0, 0, hostname, proxy).await else { return None };
    client = client.with_stealth(stealth.clone());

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
/// are not judged.
fn check_export_acls(exports: &[ExportEntry], findings: &mut Vec<Finding>) {
    for export in exports {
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
async fn check_insecure_port(mount: &NfsMountClient, addr: SocketAddr, export_path: &str, findings: &mut Vec<Finding>, proxy: Option<&str>) {
    // Cannot control the source port through a SOCKS5 proxy.
    if proxy.is_some() {
        return;
    }
    match mount.mount_unprivileged(addr, export_path).await {
        Ok(_) => {
            findings.push(make_finding(
                &FindingSpec {
                    id: "F-7.2",
                    title: "Export accepts connections from unprivileged ports (insecure)",
                    desc: &format!("Export {export_path} accepted a MOUNT MNT request from source port 1024 (unprivileged). The `insecure` export option is active, allowing any user-space process to mount the export without root privileges."),
                    evidence: "unprivileged_port_accepted=true, source_port=1024",
                    remediation: "Remove the `insecure` option from /etc/exports. The default `secure` restricts MOUNT to privileged source ports (< 1024), requiring root or CAP_NET_BIND_SERVICE.",
                    export: Some(export_path),
                },
                Severity::Medium,
            ));
        },
        Err(e) => {
            tracing::debug!(%addr, %export_path, %e, "insecure port probe rejected (secure mode enforced)");
        },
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
/// identifies the server as Linux knfsd.
fn check_execute_implies_read(impl_fingerprint: Option<&str>, findings: &mut Vec<Finding>) {
    let is_linux_knfsd = impl_fingerprint.is_some_and(|fp| fp.contains("Linux knfsd"));
    if !is_linux_knfsd {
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
fn check_plaintext_transport(exports: &[ExportAnalysis], findings: &mut Vec<Finding>) {
    // Emit only when a genuinely plaintext flavor (AUTH_SYS / AUTH_NONE) is
    // advertised AND no export offers RPCSEC_GSS (krb5/krb5i/krb5p). A
    // Kerberos-protected export advertises the GSS pseudo-flavors (now rendered as
    // "RPCSEC_GSS(krb5*)" by the flavor map), so this no longer false-positives on
    // a krb5p-only, encrypted export (F-3.1). If auth enumeration learned nothing,
    // `any_plaintext` is false and we stay silent for lack of transport evidence.
    let any_plaintext = exports.iter().any(|ea| ea.auth_methods.iter().any(|m| m == "AUTH_SYS" || m == "AUTH_NONE"));
    let any_gss = exports.iter().any(|ea| ea.auth_methods.iter().any(|m| m.contains("GSS")));
    if !any_plaintext || any_gss {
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

/// Count READDIRPLUS entries for a file handle; returns None on any error.
async fn count_readdirplus(nfs3: &Nfs3Client, fh: &FileHandle) -> Option<u32> {
    let page = nfs3.list_dir_page(fh, 0, cookieverf3([0u8; 8])).await.ok()?;
    Some(u32::try_from(page.entries.len()).unwrap_or(u32::MAX))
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
async fn run_nis_check(portmap: &PortmapClient, addr: SocketAddr, findings: &mut Vec<Finding>) {
    let Ok(nis) = portmap.detect_nis(addr).await else { return };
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
async fn run_amplification_check(portmap: &PortmapClient, addr: SocketAddr, findings: &mut Vec<Finding>) {
    let Ok(amp) = portmap.measure_amplification(addr).await else { return };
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
async fn check_webnfs_public_handle(addr: SocketAddr, nfs_port: u16, nfs_versions: &[u32], findings: &mut Vec<Finding>, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) {
    use onc_rpc_client::rpc::opaque_auth;
    use onc_rpc_client::transport::direct::DirectTransport;
    use onc_rpc_client::transport::tokio::TokioIo;

    stealth.wait().await;

    let nfs_addr = SocketAddr::new(addr.ip(), nfs_port);

    // NFSv3 public handle: zero-length (send a GETATTR with an empty fh).
    if nfs_versions.contains(&3)
        && let Some(stream) = tokio::time::timeout(timeout, connect_tcp(nfs_addr, proxy)).await.ok().and_then(Result::ok)
    {
        let transport = DirectTransport::new(TokioIo::new(stream));
        let empty_fh = FileHandle::from_bytes(&[]);
        let client = nfs_v3::Nfs3Client::new(transport);
        if let Ok(attrs) = client.attrs(&empty_fh).await {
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
            return;
        }
    }

    // NFSv2 public handle: all-zero 32 bytes.
    if nfs_versions.contains(&2)
        && let Some(stream2) = tokio::time::timeout(timeout, connect_tcp(nfs_addr, proxy)).await.ok().and_then(Result::ok)
    {
        let cred = AuthSys::new(0, 0, hostname);
        let opaque = cred.to_opaque_auth(crate::proto::auth::next_stamp());
        let transport2 = DirectTransport::with_auth(TokioIo::new(stream2), opaque, opaque_auth::default());
        let client = nfs_v2::Nfs2Client::new(transport2);
        let zero_fh = nfs_v2::wire::Nfs2FileHandle([0u8; 32]);
        if let Ok(attrs) = client.getattr(&zero_fh).await {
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
        }
    }
}

/// Checks that work with any file handle (no v3 client or specific version needed).
///
/// Shared between the v3 main path and the v4 fallback path.
async fn run_handle_checks(addr: SocketAddr, nfs_port: u16, fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) {
    check_windows_signing(fh, export_path, findings);
    check_handle_entropy(fh, export_path, findings);
    check_nfs_acl(addr, nfs_port, fh, export_path, findings, proxy, hostname, stealth, timeout).await;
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
async fn probe_file_access(nfs3: &Nfs3Client, root_fh: &FileHandle, path: &str, uid: u32, gid: u32, via_escape: bool) -> (FileAccessTest, Vec<LeakedMetadata>) {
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
                return (result, leaks);
            },
            Ok(_) | Err(_) => return (result, leaks),
        }
    }

    // Attempt READ using the raw wire call to capture failure-arm metadata.
    let read_args = READ3args { file: current.to_nfs_fh3(), offset: 0, count: 128 };
    match test_client.read(&read_args).await {
        Ok(Nfs3Result::Ok(ok)) => {
            result.readable = true;
            result.preview = Some(String::from_utf8_lossy(ok.data.0.as_ref()).chars().take(64).collect());
        },
        Ok(Nfs3Result::Err((status, fail))) => {
            if matches!(status, nfsstat3::NFS3ERR_ACCES | nfsstat3::NFS3ERR_PERM)
                && let Nfs3Option::Some(ref attrs) = fail.file_attributes
            {
                leaks.push(LeakedMetadata { operation: "READ", path: path.to_owned(), uid: attrs.uid, gid: attrs.gid, size: attrs.size, mode: attrs.mode });
            }
        },
        Ok(_) | Err(_) => {},
    }

    (result, leaks)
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
async fn check_btrfs_escape(nfs3: &Nfs3Client, export_fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>) {
    if FileHandleAnalyzer::fingerprint_fs(export_fh) != FsType::Btrfs {
        return;
    }
    // F-2.4 is scoped to reaching OTHER subvolumes (different subvol IDs), i.e.
    // outside the export. A bare GETATTR success proves nothing when the export
    // itself lives on the reconstructed subvolume (subvol 256, the typical export
    // target, is the first candidate). Require a working export baseline and confirm
    // each candidate resolves to content that DIFFERS from the export root.
    let Some(export_count) = count_readdirplus(nfs3, export_fh).await else { return };
    let candidates = FileHandleAnalyzer::construct_btrfs_subvol_handles(export_fh, 16);
    let mut hits = 0u32;
    let mut tried = 0u32;
    for candidate in &candidates {
        // Skip a candidate that reconstructs the export's own handle -- resolving it
        // cannot demonstrate a boundary crossing.
        if candidate.root_handle == *export_fh {
            continue;
        }
        tried += 1;
        // A different entry count means a different directory (a different subvolume),
        // not the export's own subvolume root.
        if matches!(count_readdirplus(nfs3, &candidate.root_handle).await, Some(c) if c != export_count) {
            hits += 1;
        }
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

/// The findings that are only looked for over NFSv3: without an NFSv3 handle
/// for the export they are not tested, whatever NFSv4 shows.
const V3_ONLY_CHECKS: [&str; 2] = ["F-7.3", "F-4.4"];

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
    let mut skip = |reason: String| untested.extend(V3_ONLY_CHECKS.iter().map(|id| Untested::new(id, export_path, reason.clone())));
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
            skip(format!("the export root could not be listed: {e}"));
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
async fn check_no_root_squash(nfs3: &Nfs3Client, dir_fh: &FileHandle, export_path: &str, squash_anon_uid: Option<u32>, findings: &mut Vec<Finding>) {
    let root_client = nfs3.with_credential(Credential::Sys(AuthSys::with_groups(0, 0, &[], nfs3.machinename())), 0, 0);

    let Ok(created) = root_client.create_file(dir_fh, PROBE_NAME, sattr3::default()).await else { return };

    // GETATTR to check the resulting ownership.
    let file_uid = match created {
        Some(ref fh) => nfs3.attrs(fh).await.ok().map(|a| a.uid),
        None => None,
    };

    // Always attempt cleanup regardless of getattr result.
    remove_probe_file(&root_client, dir_fh, export_path).await;

    // If the uid=99999 probe ALSO landed as uid 0, every client UID is squashed
    // to root (all_squash + anonuid=0) -- that is F-7.5, not no_root_squash, so
    // suppress F-4.1 to avoid the wrong remediation. Only uid 0 specifically
    // being honoured (non-root retaining a non-zero identity, or the non-root
    // probe being denied entirely / unknown) is genuine no_root_squash.
    let all_uids_squashed_to_root = squash_anon_uid == Some(0);
    if file_uid == Some(0) && !all_uids_squashed_to_root {
        findings.push(make_finding(
            &FindingSpec {
                id: "F-4.1",
                title: "no_root_squash detected  --  uid=0 credentials not remapped",
                desc: "A file created with AUTH_SYS uid=0 is owned by root on the server. \
                       root_squash is disabled, granting the NFS client full root access \
                       (RFC 1813 S4.4, RFC 2623 S2.5).",
                evidence: &format!("probe_file owned by uid={}", file_uid.unwrap_or(0)),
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
async fn check_squash_config(nfs3: &Nfs3Client, dir_fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>) -> Option<u32> {
    const PROBE_UID: u32 = 99_999;
    let probe_client = nfs3.with_credential(Credential::Sys(AuthSys::with_groups(PROBE_UID, PROBE_UID, &[], nfs3.machinename())), PROBE_UID, PROBE_UID);

    let Ok(created) = probe_client.create_file(dir_fh, PROBE_NAME, sattr3::default()).await else { return None };

    let observed_uid = match created {
        Some(ref fh) => nfs3.attrs(fh).await.ok().map(|a| a.uid),
        None => None,
    };

    // Cleanup probe file before reporting.
    remove_probe_file(&probe_client, dir_fh, export_path).await;

    let uid = observed_uid?;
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
async fn run_nfs4_export_checks(addr: SocketAddr, nfs_port: u16, export_path: &str, findings: &mut Vec<Finding>, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) {
    // NFSv4 SECINFO check: verify auth methods from the NFSv4 perspective (F-3.4).
    check_nfs4_secinfo(addr, nfs_port, export_path, findings, proxy, hostname, stealth, timeout).await;
    // NFSv4 per-path SECINFO: walk subdirectories and compare auth flavors to the root.
    check_nfs4_secinfo_per_path(addr, nfs_port, export_path, findings, proxy, stealth, timeout).await;
    // NFSv4 FATTR4_SEC_LABEL: read SELinux labels via GETATTR.
    check_nfs4_sec_label(addr, nfs_port, export_path, findings, proxy, stealth, timeout).await;
    // NFSv4 named attributes (xattrs) via OPENATTR + READDIR.
    check_nfs4_xattrs(addr, nfs_port, export_path, findings, proxy, stealth, timeout).await;
    // NFSv4 LOOKUPP export escape (F-2.11).
    check_nfs4_lookupp_escape(addr, nfs_port, export_path, findings, proxy, hostname, stealth, timeout).await;
    // NFSv4 cross-export lateral access via pseudo-root (F-2.12).
    check_nfs4_cross_export(addr, nfs_port, export_path, findings, proxy, hostname, stealth, timeout).await;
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
        findings.push(make_finding(
            &FindingSpec {
                id: "F-3.4",
                title: "NFSv4 export accepts AUTH_SYS with no Kerberos (TLS downgrade not enforced)",
                desc: &format!(
                    "NFSv4 {source} for export {export_path} returns AUTH_SYS (flavor 1) \
                     with no RPCSEC_GSS (flavor 6). An attacker can spoof arbitrary UID/GID \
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
/// Best-effort: silently returns on timeout or `PROG_MISMATCH` (NFSv3-only server).
async fn check_nfs4_secinfo(addr: SocketAddr, nfs_port: u16, export_path: &str, findings: &mut Vec<Finding>, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) {
    use crate::proto::nfs4::compound::Nfs4DirectClient;
    use crate::proto::nfs4::types::{CompoundBuilder, ResOpData};
    use crate::proto::sideband::export_components;

    let nfs4_addr = SocketAddr::new(addr.ip(), nfs_port);
    let Some(mut client) = connect_nfs4_anon(addr, nfs_port, proxy, stealth, timeout).await else { return };

    let components = export_components(export_path);
    if components.is_empty() {
        return; // root export: SECINFO on "/" is not meaningful
    }
    let Some((secinfo_name, parent)) = components.split_last() else { return };

    // --- Attempt 1: SECINFO (op 33, v4.0) ---
    let mut b = CompoundBuilder::new().putrootfh();
    for &c in parent {
        b = b.lookup(c);
    }
    let ops = b.secinfo(secinfo_name).build();

    let result = tokio::time::timeout(timeout, client.compound(ops)).await;
    let Ok(Ok(res)) = result else { return };

    if res.status == 0 {
        let entries = res.results.last().and_then(|op| if let ResOpData::SecFlavors(f) = &op.data { Some(f.as_slice()) } else { None });
        if let Some(entries) = entries {
            emit_secinfo_findings(entries, "SECINFO", export_path, findings);
            return;
        }
    }

    // --- Attempt 2: SECINFO_NO_NAME (op 52, v4.1) ---
    // SECINFO failed (NFS4ERR_NOTSUPP, NFS4ERR_OP_ILLEGAL, NFS4ERR_WRONGSEC, or
    // path error on old v4.0 servers). Try SECINFO_NO_NAME which queries the
    // security policy on the current FH itself (RFC 5661 S18.45).
    // Requires minorversion=1 and a fresh connection (previous may be tainted).
    let connect_v41 = tokio::time::timeout(timeout, Nfs4DirectClient::connect_proxy(nfs4_addr, proxy)).await;
    let Ok(Ok(client_v41)) = connect_v41 else {
        // Connection failed; try WRONGSEC oracle as last resort.
        wrongsec_flavor_oracle(nfs4_addr, export_path, &components, findings, proxy, hostname, stealth, timeout).await;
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
    wrongsec_flavor_oracle(nfs4_addr, export_path, &components, findings, proxy, hostname, stealth, timeout).await;
}

/// Use `NFS4ERR_WRONGSEC` (status 10016) as a negative auth flavor oracle.
///
/// When SECINFO and `SECINFO_NO_NAME` both fail to return flavor lists, we can
/// still infer accepted auth flavors by connecting with each flavor's credential
/// and attempting PUTROOTFH + LOOKUP(export components). The server returns
/// `NFS4ERR_WRONGSEC` (10016, RFC 7530 S13.1.6) when the flavor is rejected,
/// and success (or any other error) when the flavor is accepted for this export.
async fn wrongsec_flavor_oracle(nfs4_addr: SocketAddr, export_path: &str, components: &[&str], findings: &mut Vec<Finding>, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) {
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

        // NFS4ERR_WRONGSEC (10016) means this flavor is explicitly rejected.
        // Any other status (including success=0, permission errors, etc.) means
        // the server accepted this auth flavor for the export.
        if res.status != 10016 {
            accepted_flavors.push(flavor);
        }
    }

    if accepted_flavors.is_empty() {
        return;
    }

    // Build synthetic SecInfoEntry values from the accepted flavors so the
    // shared finding-emission logic can process them uniformly.
    let entries: Vec<nfs_v4::SecInfoEntry> = accepted_flavors.iter().map(|&f| nfs_v4::SecInfoEntry { flavor: f, gss_oid: None, gss_qop: None, gss_service: None }).collect();

    emit_secinfo_findings(&entries, "WRONGSEC oracle", export_path, findings);
}

// --- NFSv4.1 pNFS topology probe ---

/// Probe NFSv4.1 `EXCHANGE_ID` for pNFS MDS capability, then attempt GETDEVICELIST.
///
/// `EXCHANGE_ID` (RFC 5661 S18.35) returns server capability flags. When the server
/// advertises pNFS MDS role, GETDEVICELIST enumerates data-server device IDs, which
/// reveals the pNFS topology (data-server addresses the attacker may also reach).
///
/// Best-effort: silently returns if the server does not support NFSv4.1 or pNFS.
async fn probe_pnfs_topology(addr: SocketAddr, nfs_port: u16, findings: &mut Vec<Finding>, proxy: Option<&str>, stealth: &StealthConfig, timeout: std::time::Duration) {
    use crate::proto::nfs4::compound::Nfs4DirectClient;
    use crate::proto::nfs4::types::{CompoundBuilder, ResOpData};

    /// `EXCHGID4_FLAG_USE_PNFS_MDS` (RFC 5661 S18.35.3, bit 17 = `0x0002_0000`).
    const EXCHGID4_FLAG_USE_PNFS_MDS: u32 = 0x0002_0000;

    let nfs4_addr = SocketAddr::new(addr.ip(), nfs_port);

    let connect = tokio::time::timeout(timeout, Nfs4DirectClient::connect_proxy(nfs4_addr, proxy)).await;
    let Ok(Ok(mut client)) = connect else { return };
    client = client.with_stealth(stealth.clone());

    // Step 1: EXCHANGE_ID to check v4.1 support and pNFS MDS flag.
    let eid_ops = CompoundBuilder::new().exchange_id(crate::proto::nfs4::PROBE_CLIENT_OWNER, crate::proto::nfs4::PROBE_CLIENT_VERIFIER).build();
    let eid_res = tokio::time::timeout(timeout, client.compound_v41(eid_ops)).await;
    let Ok(Ok(eid_res)) = eid_res else { return };
    if eid_res.status != 0 {
        return; // v4.1 not supported or EXCHANGE_ID rejected
    }

    let server_flags = match eid_res.results.first().map(|op| &op.data) {
        Some(ResOpData::ExchangeId { flags, .. }) => *flags,
        _ => return,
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
/// Best-effort: silently returns on any error.
async fn check_nfs4_secinfo_per_path(addr: SocketAddr, nfs_port: u16, export_path: &str, findings: &mut Vec<Finding>, proxy: Option<&str>, stealth: &StealthConfig, timeout: std::time::Duration) {
    use crate::proto::nfs4::compound::Nfs4DirectClient;
    use crate::proto::nfs4::types::{CompoundBuilder, ResOpData};

    let nfs4_addr = SocketAddr::new(addr.ip(), nfs_port);

    let connect = tokio::time::timeout(timeout, Nfs4DirectClient::connect_proxy(nfs4_addr, proxy)).await;
    let Ok(Ok(mut client)) = connect else { return };
    client = client.with_stealth(stealth.clone());

    // Step 1: Get SECINFO on the export root to establish the baseline.
    let components: Vec<&str> = export_path.trim_start_matches('/').split('/').filter(|c| !c.is_empty()).collect();
    if components.is_empty() {
        return; // root export: per-path comparison not meaningful
    }
    let Some((&secinfo_name, parent)) = components.split_last() else { return };

    let mut b = CompoundBuilder::new().putrootfh();
    for &c in parent {
        b = b.lookup(c);
    }
    let root_ops = b.secinfo(secinfo_name).build();

    let root_result = tokio::time::timeout(timeout, client.compound(root_ops)).await;
    let Ok(Ok(root_res)) = root_result else { return };
    if root_res.status != 0 {
        return;
    }
    let root_flavors: Vec<u32> = match root_res.results.last().map(|op| &op.data) {
        Some(ResOpData::SecFlavors(entries)) => entries.iter().map(nfs_v4::SecInfoEntry::flavor).collect(),
        _ => return,
    };

    // Step 2: READDIR on the export root to list subdirectories (1 level deep).
    // Reconnect because the SECINFO consumed the current FH state.
    let connect2 = tokio::time::timeout(timeout, Nfs4DirectClient::connect_proxy(nfs4_addr, proxy)).await;
    let Ok(Ok(mut client2)) = connect2 else { return };
    client2 = client2.with_stealth(stealth.clone());

    let Ok(Ok(export_fh)) = tokio::time::timeout(timeout, client2.lookup_fh(&components)).await else { return };
    let Ok(Ok(subdirs)) = tokio::time::timeout(timeout, client2.list_dir(&export_fh)).await else { return };

    // Step 3: SECINFO on each subdirectory, compare to root.
    let mut mismatches: Vec<(String, Vec<u32>)> = Vec::new();
    // Cap the number of subdirectories to probe (avoid hammering large dirs).
    for subdir_name in subdirs.iter().take(20) {
        // SECINFO requires the parent FH as current + the child name.
        let sub_ops = CompoundBuilder::new().putfh(export_fh.clone()).secinfo(subdir_name).build();
        let sub_result = tokio::time::timeout(timeout, client2.compound(sub_ops)).await;
        let Ok(Ok(sub_res)) = sub_result else { continue };
        if sub_res.status != 0 {
            continue;
        }
        let sub_flavors: Vec<u32> = match sub_res.results.last().map(|op| &op.data) {
            Some(ResOpData::SecFlavors(entries)) => entries.iter().map(nfs_v4::SecInfoEntry::flavor).collect(),
            _ => continue,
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
/// Best-effort: silently returns if GETATTR for `sec_label` is not supported.
async fn check_nfs4_sec_label(addr: SocketAddr, nfs_port: u16, export_path: &str, findings: &mut Vec<Finding>, proxy: Option<&str>, stealth: &StealthConfig, timeout: std::time::Duration) {
    use crate::proto::nfs4::compound::Nfs4DirectClient;
    use crate::proto::nfs4::types::{AttrRequest, CompoundBuilder, ResOpData};

    let nfs4_addr = SocketAddr::new(addr.ip(), nfs_port);

    let connect = tokio::time::timeout(timeout, Nfs4DirectClient::connect_proxy(nfs4_addr, proxy)).await;
    let Ok(Ok(mut client)) = connect else { return };
    client = client.with_stealth(stealth.clone());

    // Build LOOKUP chain to reach the export directory, then GETATTR with sec_label.
    let components: Vec<&str> = export_path.trim_start_matches('/').split('/').filter(|c| !c.is_empty()).collect();
    let mut b = CompoundBuilder::new().putrootfh();
    for &c in &components {
        b = b.lookup(c);
    }
    let ops = b.getattr(AttrRequest::sec_label()).build();

    let result = tokio::time::timeout(timeout, client.compound(ops)).await;
    let Ok(Ok(res)) = result else { return };
    if res.status != 0 {
        return;
    }

    // The GETATTR result is the last op in the compound.
    let sec_label = res.results.last().and_then(|op| if let ResOpData::Getattr(attrs) = &op.data { attrs.sec_label.as_ref() } else { None });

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
/// Best-effort: silently returns if the server does not support named attributes
/// (`NFS4ERR_NOTSUPP`) or if no named attributes exist (`NFS4ERR_NOENT`).
async fn check_nfs4_xattrs(addr: SocketAddr, nfs_port: u16, export_path: &str, findings: &mut Vec<Finding>, proxy: Option<&str>, stealth: &StealthConfig, timeout: std::time::Duration) {
    use crate::proto::nfs4::compound::Nfs4DirectClient;
    use crate::proto::nfs4::types::{AttrRequest, CompoundBuilder, ResOpData};

    let nfs4_addr = SocketAddr::new(addr.ip(), nfs_port);

    let connect = tokio::time::timeout(timeout, Nfs4DirectClient::connect_proxy(nfs4_addr, proxy)).await;
    let Ok(Ok(mut client)) = connect else { return };
    client = client.with_stealth(stealth.clone());

    // Navigate to the export directory, then OPENATTR(create=false) + READDIR.
    let components: Vec<&str> = export_path.trim_start_matches('/').split('/').filter(|c| !c.is_empty()).collect();
    let mut b = CompoundBuilder::new().putrootfh();
    for &c in &components {
        b = b.lookup(c);
    }
    // OPENATTR changes the current FH to the named attribute directory.
    // READDIR on the named attribute directory to list xattr names.
    let ops = b.openattr(false).readdir(0, [0; 8], 4096, 65536, AttrRequest::empty()).build();

    let result = tokio::time::timeout(timeout, client.compound(ops)).await;
    let Ok(Ok(res)) = result else { return };
    // If OPENATTR failed (NFS4ERR_NOTSUPP=10004, NFS4ERR_NOENT=2), the compound
    // stops before READDIR. Check the overall status and OPENATTR op status.
    if res.status != 0 {
        return;
    }

    // The READDIR result is the last successful op.
    let xattr_names: Vec<String> = match res.results.last().map(|op| &op.data) {
        Some(ResOpData::Readdir { entries, .. }) => entries.iter().map(|e| String::from_utf8_lossy(&e.name).into_owned()).filter(|n| n != "." && n != "..").collect(),
        _ => return,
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

// --- AUTH_TOOWEAK oracle (RFC 5531 S9) ---

/// Probe whether the server enforces stronger auth than AUTH_SYS at the NFS
/// operation level.
///
/// MOUNT may accept AUTH_SYS (returning a handle and `auth_flavors`) while the
/// NFS server rejects AUTH_SYS operations with `AUTH_TOOWEAK` (RFC 5531 S9).
/// This catches the case where Kerberos is enforced for NFS operations but not
/// for MOUNT, which is common in mixed environments.
async fn check_auth_tooweak(nfs3: &Nfs3Client, root_fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>) {
    use onc_rpc_client::RpcError;
    use onc_rpc_client::rpc::auth_stat;

    if let Err(nfs_v3::Nfs3Fault::Rpc(RpcError::Auth(stat))) = nfs3.attrs(root_fh).await
        && stat == auth_stat::AUTH_TOOWEAK
    {
        findings.push(make_finding(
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
        ));
    }
}

// --- AUTH_NONE metadata leak (RFC 2623 S2.3.2) ---

/// Check whether the server allows unauthenticated GETATTR on the export root.
///
/// Some servers permit AUTH_NONE for GETATTR/FSINFO at mount time to support
/// automounters that lack Kerberos credentials (RFC 2623 S2.3.2). If GETATTR
/// with AUTH_NONE returns file attributes, metadata (uid, gid, mode, size,
/// timestamps) is leaked to any unauthenticated client.
async fn check_auth_none_leak(addr: SocketAddr, nfs_port: u16, root_fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>, proxy: Option<&str>, stealth: &StealthConfig, timeout: std::time::Duration) {
    use onc_rpc_client::transport::direct::DirectTransport;
    use onc_rpc_client::transport::tokio::TokioIo;

    stealth.wait().await;

    let nfs_addr = SocketAddr::new(addr.ip(), nfs_port);

    let Ok(Ok(stream)) = tokio::time::timeout(timeout, connect_tcp(nfs_addr, proxy)).await else { return };

    // DirectTransport defaults to AUTH_NONE.
    let transport = DirectTransport::new(TokioIo::new(stream));
    let client = nfs_v3::Nfs3Client::new(transport);

    if let Ok(attrs) = client.attrs(root_fh).await {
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
}

// --- AUTH_TLS STARTTLS probe (RFC 9289 S4.1) ---

/// Probe whether the NFS server supports RPC-with-TLS (RFC 9289).
///
/// Sends a NULL RPC with an empty AUTH_TLS (flavor 7) credential and an empty
/// AUTH_NONE verifier. If the server responds with `MSG_ACCEPTED` and an AUTH_NONE
/// reply verifier holding "STARTTLS", TLS is available and F-3.8 is reported;
/// `check_plaintext_transport` does not use the result.
async fn check_auth_tls(addr: SocketAddr, nfs_port: u16, findings: &mut Vec<Finding>, proxy: Option<&str>, stealth: &StealthConfig, timeout: std::time::Duration) {
    use onc_rpc_client::RpcClient;
    use onc_rpc_client::rpc::{auth_flavor, opaque_auth};
    use onc_rpc_client::transport::tokio::TokioIo;

    stealth.wait().await;

    let nfs_addr = SocketAddr::new(addr.ip(), nfs_port);

    let Ok(Ok(stream)) = tokio::time::timeout(timeout, connect_tcp(nfs_addr, proxy)).await else { return };

    // RFC 9289 sec. 4.1: a NULL call whose credential is AUTH_TLS with an
    // empty body, and whose verifier is an empty AUTH_NONE. A server that
    // supports RPC-with-TLS accepts it and answers with an AUTH_NONE reply
    // verifier whose body is the 8-byte token "STARTTLS". Any other answer,
    // including a plain accepted NULL, means it does not.
    let cred = opaque_auth { flavor: auth_flavor::AUTH_TLS, body: Opaque::borrowed(&[]) };
    let mut client = RpcClient::new_with_auth(TokioIo::new(stream), cred, opaque_auth::default());
    let accepted: Result<Result<onc_xdr::Void, _>, _> = tokio::time::timeout(timeout, client.call(100_003, 3, 0, &onc_xdr::Void)).await;
    if !matches!(accepted, Ok(Ok(_))) {
        return;
    }
    let starttls = client.reply_verf.as_ref().is_some_and(|v| v.flavor == auth_flavor::AUTH_NULL && v.body.as_ref() == b"STARTTLS");
    if !starttls {
        return;
    }

    findings.push(make_finding(
        &FindingSpec {
            id: "F-3.8",
            title: "RPC-with-TLS supported (RFC 9289)",
            desc: "The server answered an AUTH_TLS NULL probe with the STARTTLS \
                   verifier, so RPC-with-TLS is available for transport encryption. \
                   Note: TLS encrypts the wire but AUTH_SYS inside TLS still allows \
                   credential forging (RFC 9289 S6.3). Mutual TLS authentication is \
                   RECOMMENDED but not required.",
            evidence: "AUTH_TLS NULL accepted with the STARTTLS reply verifier",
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
async fn check_pathconf(nfs3: &Nfs3Client, root_fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>) {
    let args = PATHCONF3args { object: root_fh.to_nfs_fh3() };
    let Ok(res) = nfs3.pathconf(&args).await else { return };
    let Nfs3Result::Ok(ok) = res else { return };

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
async fn check_fsinfo_properties(nfs3: &Nfs3Client, root_fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>) {
    let Ok(info) = nfs3.info_fs(root_fh).await else { return };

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
async fn check_fsstat_capacity(nfs3: &Nfs3Client, root_fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>) {
    let Ok(stat) = nfs3.stat_fs(root_fh).await else { return };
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
async fn check_silly_renames(nfs3: &Nfs3Client, root_fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>) {
    let Ok(entries) = nfs3.list_dir(root_fh, 2000).await else { return };
    let silly: Vec<&str> = entries.iter().map(|e| e.name.as_str()).filter(|n| is_silly_rename(n)).collect();
    if silly.is_empty() {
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
async fn check_write_verifier(nfs3: &Nfs3Client, root_fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>) {
    let Ok(verf1) = nfs3.commit_verifier(root_fh).await else { return };
    let Ok(verf2) = nfs3.commit_verifier(root_fh).await else { return };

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
async fn check_rquota(portmap: Option<&PortmapClient>, addr: SocketAddr, export_path: &str, findings: &mut Vec<Finding>, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) {
    // rquotad has no fixed port; without the portmapper (--skip-rpc) there is
    // nothing to probe. RQUOTA is program 100011 (RFC 1094 era, rquota.x).
    let Some(portmap) = portmap else { return };
    stealth.wait().await;
    let rquota_port = match portmap.query_port(addr, 100_011, 1).await {
        Ok(port) if port > 0 => port,
        _ => return,
    };

    let rquota_addr = SocketAddr::new(addr.ip(), rquota_port);
    let probe_uids: &[u32] = &[0, 1000, 65534];
    let mut active: Vec<String> = Vec::new();
    let mut block_size: Option<u32> = None;

    for &uid in probe_uids {
        let Ok(result) = tokio::time::timeout(timeout, crate::proto::rquota::getquota(rquota_addr, export_path, uid, proxy, hostname, stealth)).await else {
            continue;
        };
        let Ok(result) = result else { continue };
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
    let v2_available = matches!(portmap.query_port(addr, 100_011, 2).await, Ok(port) if port > 0);

    if v2_available {
        let gid_candidates: &[u32] = &[0, 100, 1000, 65534];
        for &gid in gid_candidates {
            let Ok(result) = tokio::time::timeout(timeout, crate::proto::rquota::getquota_v2(rquota_addr, export_path, gid, 1, proxy, hostname, stealth)).await else {
                continue;
            };
            let Ok(result) = result else { continue };
            if let Some(ref quota) = result.quota
                && (quota.curblocks > 0 || quota.curfiles > 0)
            {
                active_gids.push(format!("gid={gid} blocks={} files={}", quota.curblocks, quota.curfiles));
            }
        }
    }

    if active.is_empty() && active_gids.is_empty() && block_size.is_none() {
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
    use onc_rpc_client::RpcError;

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
        Ok(_) => "Indeterminate (unexpected result shape)".to_owned(),
        Err(RpcError::GarbageArgs) => {
            // Linux knfsd: the XDR decoder rejects the zero-length filename
            // before the NFS LOOKUP procedure runs.
            "Linux knfsd (null-filename -> GARBAGE_ARGS)".to_owned()
        },
        Err(e) => {
            // Transport or other RPC-level failure -- not diagnostic.
            tracing::debug!("null-filename fingerprint probe failed: {e}");
            format!("Indeterminate ({e})")
        },
    }
}

// --- NFS_ACL POSIX ACL enumeration ---

/// F-5.14: POSIX ACL entries reveal access grants beyond mode bits.
///
/// Probes the `NFS_ACL` sideband protocol (program 100227 v3, GETACL proc 1)
/// on the NFS port. If the server returns named USER or GROUP ACL entries,
/// those UIDs/GIDs have access paths invisible to mode-bit analysis.
async fn check_nfs_acl(addr: SocketAddr, nfs_port: u16, export_fh: &FileHandle, export_path: &str, findings: &mut Vec<Finding>, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) {
    let nfs_addr = SocketAddr::new(addr.ip(), nfs_port);
    let Ok(result) = tokio::time::timeout(timeout, crate::proto::nfs_acl::getacl3(nfs_addr, export_fh.as_bytes(), proxy, hostname, stealth)).await else {
        tracing::debug!(export = export_path, "NFS_ACL GETACL timed out");
        return;
    };
    let Ok(result) = result else {
        tracing::debug!(export = export_path, "NFS_ACL GETACL RPC error");
        return;
    };
    if result.status != 0 {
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
/// request at the boundary. A successful traversal of 1+ levels proves the
/// export is a subdirectory AND the server does not enforce export boundaries
/// on LOOKUPP.
async fn check_nfs4_lookupp_escape(addr: SocketAddr, nfs_port: u16, export_path: &str, findings: &mut Vec<Finding>, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) {
    use crate::proto::nfs4::types::{ArgOp, ResOpData};

    const MAX_DEPTH: usize = 64;

    let Some(mut client) = connect_nfs4_root(addr, nfs_port, proxy, hostname, stealth, timeout).await else { return };

    let components = crate::proto::sideband::export_components(export_path);
    let export_fh = if components.is_empty() {
        let Ok(fh) = client.get_root_fh().await else { return };
        fh
    } else {
        let ops = crate::proto::sideband::build_export_lookup_ops(&components);
        let Ok(res) = client.compound(ops).await else { return };
        if res.status != 0 {
            return;
        }
        let Some(fh) = res.results.iter().find_map(|op| if let ResOpData::Fh(fh) = &op.data { Some(fh.clone()) } else { None }) else { return };
        fh
    };

    let mut current_fh = export_fh.clone();
    let mut depth: usize = 0;

    loop {
        if depth >= MAX_DEPTH {
            break;
        }
        let ops = vec![ArgOp::Putfh(current_fh.clone()), ArgOp::Lookupp, ArgOp::Getfh];
        let Ok(res) = client.compound(ops).await else { break };
        if res.status != 0 {
            break;
        }
        let Some(parent_fh) = res.results.iter().find_map(|op| if let ResOpData::Fh(fh) = &op.data { Some(fh.clone()) } else { None }) else {
            break;
        };
        if parent_fh == current_fh {
            break;
        }
        current_fh = parent_fh;
        depth += 1;
    }

    if depth == 0 || current_fh == export_fh {
        return;
    }

    // Verify root by looking up well-known directories.
    let verified = nfs4_verify_root(&mut client, &current_fh).await;
    let evidence = format!("LOOKUPP traversed {depth} levels above the export boundary. Root {}.", if verified { "confirmed (LOOKUP etc/bin/usr succeeded)" } else { "not positively confirmed" });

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
async fn check_nfs4_cross_export(addr: SocketAddr, nfs_port: u16, export_path: &str, findings: &mut Vec<Finding>, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) {
    use crate::proto::nfs4::types::{ArgOp, AttrRequest, ResOpData};

    let Some(mut client) = connect_nfs4_root(addr, nfs_port, proxy, hostname, stealth, timeout).await else { return };

    // Navigate to the export, then LOOKUPP to the pseudo-root parent.
    let components = crate::proto::sideband::export_components(export_path);
    if components.is_empty() {
        return;
    }

    let export_fh = {
        let ops = crate::proto::sideband::build_export_lookup_ops(&components);
        let Ok(res) = client.compound(ops).await else { return };
        if res.status != 0 {
            return;
        }
        let Some(fh) = res.results.iter().find_map(|op| if let ResOpData::Fh(fh) = &op.data { Some(fh.clone()) } else { None }) else { return };
        fh
    };

    // Walk up one LOOKUPP at a time to the pseudo-root. At each level the
    // parent lists the export's own path component plus any siblings; only
    // the siblings are other exports (or pseudo-directories leading to them).
    // Excluding the export's own component per level keeps its ancestors --
    // "srv" above /srv/nfs/public -- from being reported as siblings.
    let mut current_fh = export_fh;
    let mut entries_seen = 0usize;
    let mut reachable: Vec<String> = Vec::new();
    for depth in (0..components.len()).rev() {
        let ops = vec![ArgOp::Putfh(current_fh.clone()), ArgOp::Lookupp, ArgOp::Getfh];
        let Ok(res) = client.compound(ops).await else { break };
        if res.status != 0 {
            break;
        }
        let Some(parent_fh) = res.results.iter().find_map(|op| if let ResOpData::Fh(fh) = &op.data { Some(fh.clone()) } else { None }) else { break };
        if parent_fh == current_fh {
            break;
        }

        let ops = vec![ArgOp::Putfh(parent_fh.clone()), ArgOp::Readdir { cookie: 0, cookieverf: [0; 8], dircount: 4096, maxcount: 65536, attr_request: AttrRequest::empty() }];
        let names: Vec<String> = match client.compound(ops).await {
            Ok(res) if res.status == 0 => match res.results.get(1).map(|op| &op.data) {
                Some(ResOpData::Readdir { entries, .. }) => entries.iter().map(|e| String::from_utf8_lossy(&e.name).into_owned()).filter(|n| n != "." && n != "..").collect(),
                _ => Vec::new(),
            },
            _ => Vec::new(),
        };
        for (name, path) in siblings_at_level(&components, depth, &names) {
            entries_seen += 1;
            let ops = vec![ArgOp::Putfh(parent_fh.clone()), ArgOp::Lookup(name.as_bytes().to_vec()), ArgOp::Getfh];
            if let Ok(res) = client.compound(ops).await
                && res.status == 0
            {
                reachable.push(path);
            }
        }
        current_fh = parent_fh;
    }

    if reachable.is_empty() {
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

/// Verify an NFSv4 file handle points to the filesystem root by sending
/// LOOKUP for well-known top-level entries (etc, bin, usr, var, lib).
async fn nfs4_verify_root(client: &mut crate::proto::nfs4::compound::Nfs4DirectClient, fh: &[u8]) -> bool {
    use crate::proto::nfs4::types::ArgOp;
    for name in ["etc", "bin", "usr", "var", "lib"] {
        let ops = vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Lookup(name.as_bytes().to_vec()), ArgOp::Getfh];
        if let Ok(res) = client.compound(ops).await
            && res.status == 0
        {
            return true;
        }
    }
    false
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
/// Returns `None` on timeout or connect failure (v3-only server).
async fn connect_nfs4_anon(addr: SocketAddr, nfs_port: u16, proxy: Option<&str>, stealth: &StealthConfig, timeout: std::time::Duration) -> Option<crate::proto::nfs4::compound::Nfs4DirectClient> {
    let nfs4_addr = SocketAddr::new(addr.ip(), nfs_port);
    let connect = tokio::time::timeout(timeout, crate::proto::nfs4::compound::Nfs4DirectClient::connect_proxy(nfs4_addr, proxy)).await;
    connect.ok()?.ok().map(|c| c.with_stealth(stealth.clone()))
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
async fn connect_nfs4_root(addr: SocketAddr, nfs_port: u16, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) -> Option<crate::proto::nfs4::compound::Nfs4DirectClient> {
    let nfs4_addr = SocketAddr::new(addr.ip(), nfs_port);
    let connect = tokio::time::timeout(timeout, crate::proto::nfs4::compound::Nfs4DirectClient::connect_with_auth_proxy(nfs4_addr, 0, 0, hostname, proxy)).await;
    connect.ok()?.ok().map(|c| c.with_stealth(stealth.clone()))
}

/// Discover NFS exports by walking the NFSv4 pseudo-filesystem.
///
/// The pseudo-FS connects all exports under a shared namespace. Each real
/// export has a different fsid from its pseudo-directory parent. This walks
/// the tree from PUTROOTFH, comparing fsid at each level, and records the
/// path where the fsid changes as an export mount point.
async fn discover_v4_exports(addr: SocketAddr, nfs_port: u16, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) -> Vec<ExportEntry> {
    use crate::proto::nfs4::types::{ArgOp, AttrRequest, ResOpData};

    // Pseudo-FS directories nest no deeper than the deepest export path, so
    // the depth cap only stops a server that loops; the visit budget bounds
    // the RPC count on a namespace with many pseudo-directories.
    const MAX_DEPTH: usize = 16;
    const MAX_DIRS: usize = 256;

    let Some(mut client) = connect_nfs4_root(addr, nfs_port, proxy, hostname, stealth, timeout).await else { return Vec::new() };

    // Get the pseudo-root's fsid as the baseline.
    let ops = vec![ArgOp::Putrootfh, ArgOp::Getattr(AttrRequest::fsid_only())];
    let Ok(res) = client.compound(ops).await else { return Vec::new() };
    if res.status != 0 {
        return Vec::new();
    }
    let root_fsid = res.results.iter().find_map(|op| if let ResOpData::Getattr(attrs) = &op.data { attrs.fsid } else { None });
    let Some(root_fsid) = root_fsid else { return Vec::new() };

    // Get root FH for READDIR.
    let Ok(root_fh) = client.get_root_fh().await else { return Vec::new() };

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
    exports
}

/// Detect a flat-namespace NFSv4 server (e.g. Amazon EFS) where the pseudo-root
/// IS the real filesystem — there are no fsid boundaries and no child exports.
///
/// Checks whether the pseudo-root has real file content (non-empty READDIR) by
/// issuing PUTROOTFH + READDIR, then SECINFO on the first entry.  If the root
/// contains entries and SECINFO succeeds, the server is a flat namespace and we
/// return a synthetic export entry for "/" so the analyzer's per-export checks
/// can run.
async fn probe_v4_flat_namespace(addr: SocketAddr, nfs_port: u16, proxy: Option<&str>, hostname: &str, stealth: &StealthConfig, timeout: std::time::Duration) -> Option<ExportEntry> {
    use crate::proto::nfs4::types::ArgOp;

    let mut client = connect_nfs4_root(addr, nfs_port, proxy, hostname, stealth, timeout).await?;

    // Try to list the pseudo-root.  On a flat-namespace server this returns
    // real directory entries (files, subdirectories); on a pure pseudo-FS it
    // returns only the export mount-point names, which discover_v4_exports
    // already handled.  We get here only when that walk found nothing, so any
    // READDIR content means the root itself is the filesystem.
    let root_fh = client.get_root_fh().await.ok()?;
    let entries = client.list_dir(&root_fh).await.ok()?;

    // Filter out "." and "..".
    let real_entries: Vec<&String> = entries.iter().filter(|n| *n != "." && *n != "..").collect();
    if real_entries.is_empty() {
        return None;
    }

    // Confirm it's not a pseudo-FS by checking SECINFO on the first real entry.
    // A pseudo-FS directory returns NFS4ERR_WRONGSEC for SECINFO; a real export
    // returns auth flavors.  On a flat namespace, the root path itself is "/".
    let first_entry = real_entries.first()?;
    let ops = vec![ArgOp::Putrootfh, ArgOp::Secinfo(first_entry.as_bytes().to_vec())];
    let secinfo_ok = client.compound(ops).await.is_ok_and(|r| r.status == 0);

    if secinfo_ok {
        tracing::info!(entries = real_entries.len(), "NFSv4 flat namespace: root has real content");
        Some(ExportEntry { path: "/".to_owned(), allowed_hosts: Vec::new(), hosts_known: false, auth_flavors: vec![1], handle_hex: String::new() })
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            for id in V3_ONLY_CHECKS {
                result.untested.push(Untested::new(id, export, "needs an NFSv3 handle"));
            }
        }
        result.untested.push(Untested::new("F-7.3", "/f", "another reason"));
        assert_eq!(result.untested_lines(), ["F-7.3 on /f: another reason", "F-4.4, F-7.3 on /a, /b, /c and 2 more: needs an NFSv3 handle"]);
    }

    fn f71_paths(exports: &[ExportEntry]) -> Vec<String> {
        let mut findings = Vec::new();
        check_export_acls(exports, &mut findings);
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
}
