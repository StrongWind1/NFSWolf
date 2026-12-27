//! CLI argument parsing and subcommand dispatch.

pub(crate) mod analyze;
pub(crate) mod brute_handle;
pub(crate) mod clean;
pub(crate) mod convert;
pub(crate) mod decode;
pub(crate) mod escape;
pub(crate) mod mount;
pub(crate) mod probe;
pub(crate) mod scan;
pub(crate) mod shell;
pub(crate) mod target;
pub(crate) mod uid_spray;

use clap::{Parser, Subcommand};

// --- Help section headings ---------------------------------------------------
//
// Nearly every `#[arg]` carries a `help_heading = H_xxx` so `--help` renders in fixed
// sections (Target / Identity / Permissions / Network / Stealth / Output /
// Behavior). clap orders the sections by the first argument that uses each
// heading -- a subcommand's own arguments first, then the globals -- not by
// the order of the constants below.

/// Where the toolkit gets the root file handle from (positional target,
/// `--export`, or `--handle`).
pub(crate) const H_TARGET: &str = "Target / Source";

/// AUTH_SYS credential fields (uid, gid, hostname, aux GIDs).
pub(crate) const H_IDENTITY: &str = "Identity";

/// Per-operation safety belts (currently just `--allow-write`; the auto-UID
/// ladder, owner-bit elevation, suid/dev passthrough, and shared-mount
/// visibility are always-on across `shell` and `mount`).
pub(crate) const H_PERMISSIONS: &str = "Permissions";

/// Network-level toggles: alternate ports, transport, proxy, timeout.
pub(crate) const H_NETWORK: &str = "Network";

/// Timing knobs that make traffic less recognisable.
pub(crate) const H_STEALTH: &str = "Stealth";

/// Reporting / verbosity / file-output flags.
pub(crate) const H_OUTPUT: &str = "Output";

/// Per-subcommand behavior switches (the long tail of `--check-*`,
/// `--probe-*`, `--no-*`, etc.).
pub(crate) const H_BEHAVIOR: &str = "Behavior";

// -----------------------------------------------------------------------------

/// NFS security scanner, analyzer and exploitation toolkit for authorized assessments.
///
/// Common workflows:
///   nfswolf scan 192.168.1.0/24            # discover NFS servers
///   nfswolf analyze 192.168.1.10           # full security audit
///   nfswolf shell 192.168.1.10:/srv        # interactive exploration
///   nfswolf escape 192.168.1.10:/srv       # subtree-check bypass -> root handle
///   nfswolf shell 192.168.1.10 --handle HEX  # HEX = output from escape
#[derive(Parser)]
#[command(
    name = "nfswolf",
    version,
    about,
    long_about = None,
    // Suppress clap's flat `{subcommands}` block; the categorised listing is
    // rendered by `after_help` (COMMANDS_HELP) since clap can't group subcommands.
    help_template = "{about-with-newline}\n{usage-heading} {usage}\n\n{options}\n{after-help}",
    after_help = COMMANDS_HELP,
)]
pub(crate) struct Cli {
    /// AUTH_SYS UID to present to the NFS server (spoofed  --  server trusts this)
    #[arg(short = 'u', long, global = true, default_value = "1000", value_name = "UID", help_heading = H_IDENTITY)]
    pub uid: u32,

    /// AUTH_SYS GID to present to the NFS server
    #[arg(short = 'g', long, global = true, default_value = "1000", value_name = "GID", help_heading = H_IDENTITY)]
    pub gid: u32,

    /// Client hostname injected into AUTH_SYS credentials (spoofed)
    #[arg(long, global = true, default_value = "localhost", value_name = "NAME", help_heading = H_IDENTITY)]
    pub hostname: String,

    /// Auxiliary GIDs in AUTH_SYS (comma-separated, e.g. `--aux-gids 42,15`).
    /// Capped at 16 per RFC 1057 S9.2. Useful for the shadow GID trick:
    /// add 42 (Debian/Ubuntu shadow group) or 15 (SUSE shadow) to read
    /// /etc/shadow without `no_root_squash`.
    #[arg(long, global = true, value_delimiter = ',', value_name = "G1,G2,...", help_heading = H_IDENTITY)]
    pub aux_gids: Vec<u32>,

    /// Require a privileged source port (<1024) and fail if binding is not
    /// possible. Without this flag, nfswolf already tries a privileged port
    /// first and falls back to an ephemeral one automatically.
    /// Needs root or `CAP_NET_BIND_SERVICE`.
    #[arg(long, global = true, help_heading = H_NETWORK)]
    pub privileged_port: bool,

    /// Route all connections through a SOCKS5 proxy
    #[arg(long, global = true, value_name = "HOST:PORT", help_heading = H_NETWORK)]
    pub proxy: Option<String>,

    /// Probe timeout in milliseconds. Defaults: 3000 for scan probes, 5000 for
    /// analyze probes, 2000 for shell/mount NFS version detection. Calls on an
    /// established NFS session keep a fixed 30 s deadline.
    #[arg(short = 't', long, global = true, value_name = "MS", help_heading = H_NETWORK)]
    pub timeout: Option<u64>,

    /// Override the NFS port (skip portmapper GETPORT). Applies to every
    /// subcommand that opens an NFS connection; scan adds it to the ports it
    /// probes instead.
    #[arg(long, global = true, value_name = "PORT", help_heading = H_NETWORK)]
    pub nfs_port: Option<u16>,

    /// NFS protocol version to use: 2, 3, 4 (NFSv4.0), 4.1 or 4.2. Applies to
    /// `shell` and `mount`; otherwise auto-detected from the server, and --
    /// with --handle -- inferred from the handle format first (a non-32-byte
    /// handle cannot be NFSv2). 4.1 and 4.2 run in a session, which the tool
    /// opens, keeps alive and closes. Ignored by subcommands that open no
    /// versioned NFS session.
    #[arg(long, global = true, value_name = "VER", help_heading = H_NETWORK)]
    pub nfs_version: Option<NfsVersion>,

    /// Override the mount-daemon port (skip portmapper GETPORT). Applies to
    /// every MOUNT call in every subcommand.
    #[arg(long, global = true, value_name = "PORT", help_heading = H_NETWORK)]
    pub mount_port: Option<u16>,

    /// Override the portmapper/rpcbind port (default 111). Applies to every
    /// portmapper query in every subcommand.
    #[arg(long, global = true, value_name = "PORT", help_heading = H_NETWORK)]
    pub rpc_port: Option<u16>,

    /// Never contact the portmapper/rpcbind (DUMP, GETPORT, port 111), in any
    /// subcommand. NFS then uses --nfs-port or 2049; MOUNT uses --mount-port
    /// or probes the well-known mountd ports 2049 and 20048.
    #[arg(long, global = true, help_heading = H_BEHAVIOR)]
    pub skip_rpc: bool,

    /// Skip MOUNT daemon queries (EXPORT, MNT, DUMP) in scan and analyze.
    /// NFSv4 pseudo-FS discovery still runs. shell and mount skip MOUNT with
    /// --handle instead.
    #[arg(long, global = true, help_heading = H_BEHAVIOR)]
    pub skip_mountd: bool,

    /// Delay between RPC calls in milliseconds (stealth mode)
    #[arg(long, global = true, default_value = "0", value_name = "MS", help_heading = H_STEALTH)]
    pub delay: u64,

    /// Random jitter added to each delay (0 = no jitter)
    #[arg(long, global = true, default_value = "0", value_name = "MS", help_heading = H_STEALTH)]
    pub jitter: u64,

    /// Disable ANSI colour output (also set by `NO_COLOR` env var)
    #[arg(long, global = true, help_heading = H_OUTPUT)]
    pub no_color: bool,

    /// Increase log verbosity (-v info, -vv debug, -vvv trace)
    #[arg(short, long, global = true, action = clap::ArgAction::Count, help_heading = H_OUTPUT)]
    pub verbose: u8,

    /// Suppress status lines; only emit findings and errors
    #[arg(short, long, global = true, help_heading = H_OUTPUT)]
    pub quiet: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    // --- Recon: discover, audit, and break out of exports ---
    /// Discover NFS servers on a network
    Scan(scan::ScanArgs),

    /// Deep security audit of an NFS server
    Analyze(analyze::AnalyzeArgs),

    /// Escape an export to the filesystem root via `subtree_check` bypass
    Escape(escape::EscapeArgs),

    // --- Connect: interactive / filesystem access ---
    /// Interactive NFS exploration shell
    Shell(shell::ShellArgs),

    /// FUSE-mount an NFS export with UID spoofing
    #[cfg(target_os = "linux")]
    Mount(mount::MountArgs),

    // --- Advanced: last-resort handle / credential brute force ---
    /// Brute-force NFS file handles using the STALE/BADHANDLE oracle
    BruteHandle(brute_handle::BruteHandleArgs),

    /// UID/GID spray (last-resort credential discovery)
    UidSpray(uid_spray::UidSprayArgs),

    // --- Stealth: anti-forensic cleanup ---
    /// Remove mount list entries from an NFS server (UMNT / UMNTALL)
    Clean(clean::CleanArgs),

    // --- Utilities: reporting and shell integration ---
    /// Convert an `analyze --json` dump into HTML/Markdown/CSV/TXT/console
    Convert(convert::ConvertArgs),

    /// Decode an NFS file handle and print every field
    Decode(decode::DecodeArgs),

    /// Generate shell completions
    Completions(CompletionsArgs),
}

/// Categorised command listing shown in `--help` via `after_help`.
///
/// clap 4.x cannot group subcommands under headings the way it groups args
/// (`help_heading` is args-only), so the help template suppresses the auto
/// `{subcommands}` block and the grouped listing is rendered here instead. The
/// `mount` line is there only on Linux, the one target `mount` is built for, so
/// the listing stays accurate elsewhere.
#[cfg(target_os = "linux")]
const COMMANDS_HELP: &str = concat!(
    "Commands:\n",
    "  Recon:\n",
    "    scan          Discover NFS servers on a network\n",
    "    analyze       Deep security audit of an NFS server\n",
    "    escape        Break out of an export to the filesystem root (subtree_check bypass)\n",
    "  Connect:\n",
    "    shell         Interactive NFS exploration shell\n",
    "    mount         FUSE-mount an NFS export with UID spoofing\n",
    "  Advanced:\n",
    "    brute-handle  Brute-force file handles via the STALE/BADHANDLE oracle\n",
    "    uid-spray     UID/GID spray (last-resort credential discovery)\n",
    "  Stealth:\n",
    "    clean         Remove mount list entries from an NFS server\n",
    "  Utilities:\n",
    "    convert       Render an `analyze --json` dump to HTML/MD/CSV/TXT/console\n",
    "    decode        Decode an NFS file handle and print every field\n",
    "    completions   Generate shell completions\n",
    "\n",
    "Run `nfswolf <COMMAND> --help` for per-command options.",
);

/// Same listing for the `--no-default-features` build, which omits `mount`.
#[cfg(not(target_os = "linux"))]
const COMMANDS_HELP: &str = concat!(
    "Commands:\n",
    "  Recon:\n",
    "    scan          Discover NFS servers on a network\n",
    "    analyze       Deep security audit of an NFS server\n",
    "    escape        Break out of an export to the filesystem root (subtree_check bypass)\n",
    "  Connect:\n",
    "    shell         Interactive NFS exploration shell\n",
    "  Advanced:\n",
    "    brute-handle  Brute-force file handles via the STALE/BADHANDLE oracle\n",
    "    uid-spray     UID/GID spray (last-resort credential discovery)\n",
    "  Stealth:\n",
    "    clean         Remove mount list entries from an NFS server\n",
    "  Utilities:\n",
    "    convert       Render an `analyze --json` dump to HTML/MD/CSV/TXT/console\n",
    "    decode        Decode an NFS file handle and print every field\n",
    "    completions   Generate shell completions\n",
    "\n",
    "Run `nfswolf <COMMAND> --help` for per-command options.",
);

#[derive(Parser)]
pub(crate) struct CompletionsArgs {
    /// Shell to generate completions for
    #[arg(value_enum)]
    pub shell: clap_complete::Shell,
}

/// An NFS protocol version the operator can ask for with `--nfs-version`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NfsVersion {
    /// NFSv2 (RFC 1094).
    V2,
    /// NFSv3 (RFC 1813).
    V3,
    /// NFSv4, in the given minor version (RFC 7530, 8881, 7862).
    V4(nfs_v4::MinorVersion),
}

impl std::str::FromStr for NfsVersion {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        use nfs_v4::MinorVersion;
        match s {
            "2" => Ok(Self::V2),
            "3" => Ok(Self::V3),
            // A bare 4 is NFSv4.0, as it always was: the minor version is
            // never negotiated behind the operator's back.
            "4" | "4.0" => Ok(Self::V4(MinorVersion::V40)),
            "4.1" => Ok(Self::V4(MinorVersion::V41)),
            "4.2" => Ok(Self::V4(MinorVersion::V42)),
            other => Err(format!("{other:?} is not an NFS version; use 2, 3, 4, 4.1 or 4.2")),
        }
    }
}

impl std::fmt::Display for NfsVersion {
    /// The version as `--nfs-version` takes it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::V2 => f.write_str("2"),
            Self::V3 => f.write_str("3"),
            Self::V4(nfs_v4::MinorVersion::V40) => f.write_str("4"),
            Self::V4(minor) => write!(f, "4.{}", minor.as_u32()),
        }
    }
}

/// Global options extracted from the top-level CLI for passing to subcommands.
#[derive(Debug, Clone)]
pub(crate) struct GlobalOpts {
    /// Override UID for all NFS operations.
    pub uid: u32,
    /// Override GID for all NFS operations.
    pub gid: u32,
    /// Spoofed client hostname in AUTH_SYS credentials.
    pub hostname: String,
    /// Auxiliary GIDs added to AUTH_SYS credentials (capped at 16 per RFC 1057 S9.2).
    pub aux_gids: Vec<u32>,
    /// Whether to bind to a privileged port (<1024).
    pub privileged_port: bool,
    /// Optional SOCKS5 proxy address.
    pub proxy: Option<String>,
    /// Probe timeout in milliseconds; `None` means each subcommand's own default.
    pub timeout: Option<u64>,
    /// Override NFS port (skip portmapper) when set.
    pub nfs_port: Option<u16>,
    /// Explicit NFS protocol version; `None` means auto-detect.
    pub nfs_version: Option<NfsVersion>,
    /// Override mount-daemon port (skip portmapper) when set.
    pub mount_port: Option<u16>,
    /// Override portmapper/rpcbind port when set.
    pub rpc_port: Option<u16>,
    /// Skip all portmapper/rpcbind probes.
    pub skip_rpc: bool,
    /// Skip MOUNT daemon queries in scan and analyze.
    pub skip_mountd: bool,
    /// Delay between operations in milliseconds.
    pub delay: u64,
    /// Random jitter added to delay in milliseconds.
    pub jitter: u64,
    /// Disable colored output.
    pub no_color: bool,
    /// Verbose logging level (0 = warn, 1 = info, 2 = debug, 3+ = trace).
    pub verbose: u8,
    /// Suppress non-essential output.
    pub quiet: bool,
}

impl Cli {
    /// Extract the global options into a standalone struct.
    ///
    /// Called in `main()` before matching on the subcommand so global
    /// values survive the partial move of `cli.command`.
    #[must_use]
    pub(crate) fn global_opts(&self) -> GlobalOpts {
        GlobalOpts {
            uid: self.uid,
            gid: self.gid,
            hostname: self.hostname.clone(),
            aux_gids: self.aux_gids.clone(),
            privileged_port: self.privileged_port,
            proxy: self.proxy.clone(),
            timeout: self.timeout,
            nfs_port: self.nfs_port,
            nfs_version: self.nfs_version,
            mount_port: self.mount_port,
            rpc_port: self.rpc_port,
            skip_rpc: self.skip_rpc,
            skip_mountd: self.skip_mountd,
            delay: self.delay,
            jitter: self.jitter,
            no_color: self.no_color,
            verbose: self.verbose,
            quiet: self.quiet,
        }
    }
}

impl GlobalOpts {
    /// Network options for every connection a subcommand opens: proxy,
    /// mountd/NFS/portmapper ports, `--skip-rpc` and `--privileged-port`.
    #[must_use]
    pub(crate) fn connect_opts(&self) -> crate::proto::conn::ConnectOpts {
        crate::proto::conn::ConnectOpts { proxy: self.proxy.clone(), rpc_port: self.rpc_port, skip_rpc: self.skip_rpc, mount_port: self.mount_port, nfs_port: self.nfs_port, privileged_port: self.privileged_port }
    }

    /// `--timeout` in milliseconds, or `default_ms` when the flag was not given.
    #[must_use]
    pub(crate) fn timeout_ms_or(&self, default_ms: u64) -> u64 {
        self.timeout.unwrap_or(default_ms)
    }
}

pub(crate) fn completions(args: &CompletionsArgs) {
    let mut cmd = <Cli as clap::CommandFactory>::command();
    clap_complete::generate(args.shell, &mut cmd, "nfswolf", &mut std::io::stdout());
}

/// Print a `# rerun: ...` line to stderr after a successful subcommand.
///
/// The line echoes back the literal argv the user typed (minus the
/// program name), which is the most useful thing to copy into shell
/// history. Skipped when `--quiet` is set.
pub(crate) fn emit_replay(globals: &GlobalOpts) {
    if globals.quiet {
        return;
    }
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() {
        return;
    }
    eprintln!("# rerun: nfswolf {}", argv.join(" "));
}

#[cfg(test)]
mod tests {
    use nfs_v4::MinorVersion;

    use super::NfsVersion;

    /// A bare 4 stays NFSv4.0, as it was before the tool spoke 4.1 and 4.2.
    #[test]
    fn nfs_versions_parse_and_print_as_the_flag_takes_them() {
        let cases = [("2", NfsVersion::V2), ("3", NfsVersion::V3), ("4", NfsVersion::V4(MinorVersion::V40)), ("4.1", NfsVersion::V4(MinorVersion::V41)), ("4.2", NfsVersion::V4(MinorVersion::V42))];
        for (text, version) in cases {
            assert_eq!(text.parse::<NfsVersion>(), Ok(version));
            assert_eq!(version.to_string(), text, "what is printed is what the flag takes");
        }
        assert_eq!("4.0".parse::<NfsVersion>(), Ok(NfsVersion::V4(MinorVersion::V40)));
        for bad in ["", "1", "5", "4.3", "v4", "4.", " 4"] {
            assert!(bad.parse::<NfsVersion>().is_err(), "{bad:?}");
        }
        assert_eq!("9".parse::<NfsVersion>().unwrap_err(), "\"9\" is not an NFS version; use 2, 3, 4, 4.1 or 4.2");
    }
}
