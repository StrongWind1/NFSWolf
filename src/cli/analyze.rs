//! Deep security analysis of NFS servers.
//!
//! Every analysis runs the full read-only check matrix. The only opt-in is
//! `--allow-write`, which adds the squash and `no_root_squash` probes: they
//! create a test file and remove it again, so without the flag `analyze`
//! never modifies the server (design rule 8).
//!
//! Output split: human-readable to stdout by default; pass `--json` to emit
//! machine-readable JSON instead (to stdout, or to a file with `--json FILE`).
//! Capture that JSON and feed it to `nfswolf convert` to render
//! HTML/Markdown/CSV/etc.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use colored::Colorize as _;

use crate::cli::{GlobalOpts, H_BEHAVIOR, H_OUTPUT, H_PERMISSIONS, H_TARGET};
use crate::engine::analyzer::{AnalysisResult, AnalyzeConfig, Analyzer};
use crate::proto::auth::{AuthSys, Credential};
use crate::proto::circuit::CircuitBreaker;
use crate::proto::conn::ReconnectStrategy;
use crate::proto::nfs3::Nfs3Client;
use crate::proto::pool::{ConnectionPool, PoolKey};
use crate::proto::transport::PooledTransport;
use crate::util::stealth::StealthConfig;

/// Deep security audit of one or more NFS servers.
///
/// Enumerates exports, detects authentication weaknesses, tests for escape
/// vulnerabilities, and reports all findings with severity ratings. Every
/// read-only check runs unconditionally; the write probes run only with
/// `--allow-write`. The other knobs are which file paths to test and which
/// UIDs/GIDs to try on them.
///
/// Output:
///   default      ANSI-coloured human-readable summary on stdout
///   --json       machine-readable JSON on stdout (capture with `> file.json`
///                and pass to `nfswolf convert` to render HTML/MD/CSV/TXT)
///
/// Examples:
///   nfswolf analyze 192.168.1.10
///   nfswolf analyze -f hosts.txt
///   nfswolf analyze 10.0.0.1 --test-read /etc/shadow --test-read-gids 0,42
///   nfswolf analyze target --json > results.json && \
///     nfswolf convert -i results.json --format html -o report.html
#[derive(Parser)]
pub(crate) struct AnalyzeArgs {
    /// Target NFS server: IP or hostname. Omit if using -f.
    #[arg(required_unless_present = "targets_file", help_heading = H_TARGET)]
    pub target: Option<String>,

    /// REQUIRED (when no positional target): file of targets, one per line
    #[arg(short = 'f', long = "file", alias = "targets", value_name = "FILE", help_heading = H_TARGET)]
    pub targets_file: Option<String>,

    /// Test if a remote file is readable after export escape.
    /// Tries every --test-read-uids x --test-read-gids pair (default: uid 0
    /// with the root and shadow GIDs).
    /// Can be specified multiple times for different paths.
    /// Defaults to /etc/shadow when omitted.
    #[arg(long = "test-read", value_name = "PATH", help_heading = H_BEHAVIOR)]
    pub test_read_paths: Vec<String>,

    /// GIDs to try when testing file readability (comma-separated).
    /// Applied to each --test-read path. Default: 0,42,15
    /// (root, Debian shadow, SuSE shadow).
    #[arg(long = "test-read-gids", value_delimiter = ',', help_heading = H_BEHAVIOR)]
    pub test_read_gids: Vec<u32>,

    /// UIDs to try when testing file readability (comma-separated).
    /// Applied to each --test-read path. Default: 0
    #[arg(long = "test-read-uids", value_delimiter = ',', help_heading = H_BEHAVIOR)]
    pub test_read_uids: Vec<u32>,

    /// Run the write probes: create and remove a test file as uid 0 and as
    /// uid 99999 in each writable export. They are the only checks for
    /// `no_root_squash` (F-4.1), `all_squash` with anonuid=0 (F-7.5) and honoured
    /// forged UIDs (F-1.2). Without this flag analyze never writes.
    #[arg(long, help_heading = H_PERMISSIONS)]
    pub allow_write: bool,

    /// Emit machine-readable JSON instead of human-readable output. With no value
    /// or `-` it goes to stdout (`nfswolf analyze target --json > results.json`);
    /// with a path it is written to that file, matching `scan --json <FILE>`.
    #[arg(long, value_name = "FILE", num_args = 0..=1, default_missing_value = "-", help_heading = H_OUTPUT)]
    pub json: Option<PathBuf>,
}

impl AnalyzeArgs {
    /// Effective GIDs to use for file read tests.
    /// Falls back to well-known shadow GIDs if none specified.
    pub(crate) fn effective_test_gids(&self) -> Vec<u32> {
        if self.test_read_gids.is_empty() {
            vec![0, 42, 15] // root, Debian shadow, SuSE shadow
        } else {
            self.test_read_gids.clone()
        }
    }

    /// Effective UIDs to use for file read tests.
    pub(crate) fn effective_test_uids(&self) -> Vec<u32> {
        if self.test_read_uids.is_empty() { vec![0] } else { self.test_read_uids.clone() }
    }

    /// Effective paths to test readability on.  Defaults to /etc/shadow when
    /// the operator did not supply any explicit `--test-read` paths.
    pub(crate) fn effective_test_paths(&self) -> Vec<String> {
        if self.test_read_paths.is_empty() { vec!["/etc/shadow".to_owned()] } else { self.test_read_paths.clone() }
    }
}

/// Run the analyze command.
pub(crate) async fn run(args: AnalyzeArgs, globals: &GlobalOpts) -> anyhow::Result<()> {
    let targets = collect_targets(&args)?;
    let mut all_results: Vec<AnalysisResult> = Vec::with_capacity(targets.len());

    let pb = if targets.len() > 1 && !globals.quiet && args.json.is_none() {
        let pb = indicatif::ProgressBar::new(u64::try_from(targets.len()).unwrap_or(u64::MAX));
        pb.set_style(indicatif::ProgressStyle::default_bar().template("[*] Analyzing {bar:40.cyan/blue}  {pos}/{len}  ({msg})  [{elapsed_precise} / ~{eta_precise}]").unwrap_or_else(|_| indicatif::ProgressStyle::default_bar()));
        pb.set_message("0 finding(s)");
        Some(pb)
    } else {
        None
    };

    for host in &targets {
        tracing::info!(%host, "analyzing NFS server");
        if !globals.quiet && args.json.is_none() {
            eprintln!("{}", crate::output::status_info(&format!("Analyzing {host}...")));
        }
        let start = std::time::Instant::now();
        // Isolate per-host failures: one unreachable/unparseable target must not
        // discard every other host's result (especially in --json batch mode).
        let result = match run_single(host, &args, globals).await {
            Ok(r) => r,
            Err(e) => {
                if !globals.quiet {
                    eprintln!("{}", crate::output::status_warn(&format!("Skipping {host}: {e}")));
                }
                tracing::warn!(%host, err = %e, "analyze: host failed, skipping");
                continue;
            },
        };
        if args.json.is_some() {
            // Defer printing until every host has been analysed so the JSON
            // output is a single array.
        } else {
            print_result(&result);
            if !globals.quiet {
                eprintln!("{}", crate::output::status_info(&format!("Completed in {}  --  {} finding(s)", crate::output::elapsed(start), result.findings.len())));
            }
        }
        all_results.push(result);
        if let Some(ref pb) = pb {
            let total_findings: usize = all_results.iter().map(|r| r.findings.len()).sum();
            pb.set_message(format!("{total_findings} finding(s)"));
            pb.inc(1);
        }
    }

    if let Some(ref pb) = pb {
        pb.finish_and_clear();
    }

    if let Some(dest) = &args.json {
        let json = serde_json::to_string_pretty(&all_results)?;
        if dest.as_os_str() == "-" {
            println!("{json}");
        } else {
            std::fs::write(dest, &json)?;
            if !globals.quiet {
                eprintln!("{}", crate::output::status_ok(&format!("JSON written -> {}", dest.display())));
            }
        }
    }

    crate::cli::emit_replay(globals);
    Ok(())
}

/// Collect target strings from CLI arg or targets file.
///
/// `<HOST>:/path` is accepted but the export portion is ignored -- analyze
/// enumerates exports itself, so the colon syntax is a convenience for
/// users running mixed pipelines (`nfswolf shell host:/srv` followed by
/// `nfswolf analyze host:/srv`).
fn collect_targets(args: &AnalyzeArgs) -> anyhow::Result<Vec<String>> {
    if let Some(ref file) = args.targets_file {
        let content = std::fs::read_to_string(file).map_err(|e| anyhow::anyhow!("read targets file {file}: {e}"))?;
        // Mirror the scanner's loader (src/engine/scanner.rs): trim each line,
        // then skip blank lines and `#` comments so a hosts.txt that works with
        // `scan -f` also works with `analyze -f`.
        Ok(content.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(strip_export).collect())
    } else {
        Ok(args.target.iter().map(|t| strip_export(t)).collect())
    }
}

/// Strip the trailing `:/...` from a target string, if present.
fn strip_export(s: &str) -> String {
    s.find(":/").map_or_else(|| s.to_owned(), |idx| s[..idx].to_owned())
}

/// Analyze a single NFS host and return all findings.
async fn run_single(host: &str, args: &AnalyzeArgs, globals: &GlobalOpts) -> anyhow::Result<AnalysisResult> {
    // Resolve the target to an IP literal so DNS names and IPv6 work the same
    // way they do for `scan`.  The shared resolver lives in cli::target.
    let ip = crate::cli::target::resolve_host(host)?;
    let addr = SocketAddr::new(ip, 111);
    // The analyzer reconstructs `host:port` via SocketAddr::parse
    // (engine::analyzer::analyze), so an IPv6 literal must be bracketed --
    // `2001:db8::1:2049` is unparseable, `[2001:db8::1]:2049` is not.
    let host_for_config = if ip.is_ipv6() { format!("[{ip}]") } else { ip.to_string() };

    let pool = Arc::new(ConnectionPool::with_opts(globals.connect_opts()));
    let circuit = Arc::new(CircuitBreaker::default_config());
    let cred = Credential::Sys(AuthSys::new(globals.uid, globals.gid, &globals.hostname));
    let pool_key = PoolKey { host: addr, export: "/".to_owned(), uid: globals.uid, gid: globals.gid };
    let stealth = StealthConfig::new(globals.delay, globals.jitter);
    let nfs3 = Arc::new(Nfs3Client::new(PooledTransport::new(Arc::clone(&pool), pool_key, Arc::clone(&circuit), stealth, cred, ReconnectStrategy::Persistent)));

    let mount_client = crate::cli::probe::make_mount_client(globals);
    let portmap_client = globals.connect_opts().portmap();
    let analyzer = Analyzer::new(nfs3, mount_client, portmap_client, pool, circuit, globals.hostname.clone(), globals.aux_gids.clone())
        .with_stealth(StealthConfig::new(globals.delay, globals.jitter))
        .with_net(globals.connect_opts())
        .with_skip_mountd(globals.skip_mountd)
        .with_timeout(globals.timeout.map(std::time::Duration::from_millis))
        .with_allow_write(args.allow_write);
    let config = AnalyzeConfig { host: host_for_config, port: globals.nfs_port.unwrap_or(2049), test_paths: args.effective_test_paths(), test_uids: args.effective_test_uids(), test_gids: args.effective_test_gids() };
    tracing::info!(%host, "running security checks");
    analyzer.analyze(&config).await
}

/// Print analysis result to stdout with full structured output.
fn print_result(r: &AnalysisResult) {
    println!();
    crate::output::banner(&format!("NFS Security Analysis: {}", r.host));
    println!();

    // Host summary line
    if let Some(os) = &r.os_guess {
        let versions = r.nfs_versions.join(", ");
        println!("  {}  {}  |  {}  {}", "OS:".dimmed(), os, "NFS:".dimmed(), versions);
    }
    if let Some(fp) = &r.impl_fingerprint {
        println!("  {}  {}", "Impl:".dimmed(), fp);
    }
    println!("  {}  {}", "Timestamp:".dimmed(), r.timestamp);
    if let Some(summary) = r.write_probes_summary() {
        let line = if r.write_probes == Some(true) { summary.normal() } else { summary.yellow() };
        println!("  {}  {}", "Write probes:".dimmed(), line);
    }
    // A check listed here reached no verdict; its finding being absent from
    // the report says nothing either way.
    for line in r.untested_lines() {
        println!("  {}  {}", "Not tested:".dimmed(), crate::output::sanitize_terminal(&line).yellow());
    }
    println!();

    // Exports table
    crate::output::section_header("Exports");
    let rows: Vec<crate::output::ExportRow> = r
        .exports
        .iter()
        .map(|e| {
            let clients = if !e.hosts_known {
                "(not listed: found via NFSv4)".to_owned()
            } else if e.allowed_hosts.is_empty() {
                "*".to_owned()
            } else {
                e.allowed_hosts.join(", ")
            };
            let auth = e.auth_methods.join(", ");
            let has_wildcard = e.hosts_known && (e.allowed_hosts.is_empty() || e.allowed_hosts.iter().any(|h| h == "*"));
            let has_gss = e.auth_methods.iter().any(|a| a.contains("GSS") || a.contains("krb"));
            let mut flags = Vec::new();
            if has_wildcard {
                flags.push("WILDCARD");
            }
            if !has_gss && !auth.is_empty() {
                flags.push("AUTH_SYS_ONLY");
            }
            crate::output::ExportRow { path: e.path.clone(), clients, auth, flags: flags.join(" "), handle_hex: e.file_handle.clone() }
        })
        .collect();
    crate::output::print_export_table(&rows);
    println!();

    // File handles (copy-paste friendly)
    let handles: Vec<_> = r.exports.iter().filter(|e| !e.file_handle.is_empty()).collect();
    if !handles.is_empty() {
        crate::output::section_header("File Handles");
        for e in &handles {
            crate::output::print_handle(&e.path, &e.file_handle);
        }
        println!();
    }

    // Findings
    crate::output::section_header("Findings");
    crate::output::print_findings_summary(&r.findings);
    println!();
    crate::output::print_findings(&r.findings);
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json_dest(args: &[&str]) -> Option<PathBuf> {
        AnalyzeArgs::try_parse_from(args).unwrap().json
    }

    /// Absent means console output; a bare `--json` or `--json -` means
    /// stdout; `--json FILE` names the file.
    #[test]
    fn json_flag_forms() {
        assert_eq!(json_dest(&["analyze", "host"]), None);
        assert_eq!(json_dest(&["analyze", "host", "--json"]), Some(PathBuf::from("-")));
        assert_eq!(json_dest(&["analyze", "host", "--json", "-"]), Some(PathBuf::from("-")));
        assert_eq!(json_dest(&["analyze", "host", "--json", "out.json"]), Some(PathBuf::from("out.json")));
    }
}
