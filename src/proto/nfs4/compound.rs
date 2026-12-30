//! NFSv4 COMPOUND client  --  sends batched operation sequences.
//!
//! Each method builds an op sequence, sends a single COMPOUND RPC, and returns
//! the raw `CompoundRes` for the caller to interpret.
//!
//! `Nfs4DirectClient` holds one raw TCP connection to the NFS port and speaks no
//! MOUNT protocol, because NFSv4 has none -- the export tree is reached from
//! PUTROOTFH instead.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::Context as _;
use nfs_v4::{MinorVersion, Nfs4Status, SessionParams};
use onc_rpc_client::DirectTransport;
use onc_rpc_client::transport::net::Connector as _;
use onc_rpc_client::transport::tokio::{TokioConnector, TokioIo};
use tokio::net::TcpStream;

use crate::proto::nfs4::types::{ArgOp, AttrRequest, CompoundBuilder, CompoundRes, ResOpData};
use crate::util::stealth::StealthConfig;

// =============================================================================
// Nfs4DirectClient  --  pool-free, single-connection NFSv4 client
// =============================================================================

/// The library client over one connection with no policy of its own.
type Direct = nfs_v4::Nfs4Client<DirectTransport<TokioIo<TcpStream>>>;

/// NFSv4 client that connects directly to the NFS port without the MOUNT protocol.
///
/// Unlike `Nfs4Client` (pool-backed, used by the v4 shell and `mount`), this
/// client holds a single raw TCP connection to the NFS port. Intended for two
/// use cases:
///
/// 1. **Probes** in the scanner and analyzer, and NFSv4 version detection.
/// 2. **`escape`**: NFSv4 seed gathering and upward (LOOKUPP) traversal.
///
/// It speaks NFSv4.0 with no clientid or lease, under the credential chosen
/// at connect time (AUTH_NONE or AUTH_SYS) -- until a server refuses minor
/// version 0, as one that speaks nothing older than NFSv4.1 does. Then it
/// opens an NFSv4.1 session on the same connection and carries on in it, so
/// the callers' probes work against either kind of server. The session and
/// its client ID are destroyed when the client is dropped.
pub(crate) struct Nfs4DirectClient {
    client: Arc<Direct>,
    addr: SocketAddr,
    /// Timing profile applied before every COMPOUND (Critical Design Rule 10).
    stealth: StealthConfig,
    /// An NFSv4.1 session has been tried on this connection, successfully or
    /// not; it is not tried twice.
    session_tried: bool,
}

impl std::fmt::Debug for Nfs4DirectClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Nfs4DirectClient").field("addr", &self.addr).field("minor_version", &self.client.minor_version()).finish_non_exhaustive()
    }
}

impl Drop for Nfs4DirectClient {
    /// Leave no session behind: destroy it, and its client ID, in the
    /// background. A client that never left NFSv4.0 has nothing to destroy.
    fn drop(&mut self) {
        let Some(session) = self.client.session() else {
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let (client, clientid, minor) = (Arc::clone(&self.client), session.clientid(), self.client.minor_version());
        drop(runtime.spawn(async move {
            if let Err(e) = client.close_session().await {
                tracing::debug!(error = %e, "DESTROY_SESSION after an NFSv4.1 probe failed");
            }
            if let Err(e) = client.destroy_clientid(clientid, minor).await {
                tracing::debug!(error = %e, "DESTROY_CLIENTID after an NFSv4.1 probe failed");
            }
        }));
    }
}

impl Nfs4DirectClient {
    /// Open a TCP connection, tunnelling through a SOCKS5 proxy when configured.
    async fn connect_tcp(addr: SocketAddr, proxy: Option<&str>) -> anyhow::Result<TokioIo<TcpStream>> {
        if let Some(p) = proxy {
            let proxy_addr = crate::proto::conn::parse_proxy_addr(p)?;
            let stream = crate::proto::conn::socks5_connect(proxy_addr, addr).await.with_context(|| format!("SOCKS5 connect to {addr} via {p}"))?;
            Ok(TokioIo::new(stream))
        } else {
            TokioConnector.connect(addr).await.with_context(|| format!("NFSv4 TCP connect to {addr}"))
        }
    }

    /// Connect via an optional SOCKS5 proxy, using AUTH_NONE.
    pub(crate) async fn connect_proxy(addr: SocketAddr, proxy: Option<&str>) -> anyhow::Result<Self> {
        tracing::debug!(%addr, "NFSv4 direct connect (AUTH_NONE)");
        let null_auth = onc_rpc_client::rpc::opaque_auth::default();
        let io = Self::connect_tcp(addr, proxy).await?;
        let client = Arc::new(nfs_v4::Nfs4Client::new(DirectTransport::with_auth(io, null_auth.clone(), null_auth)));
        Ok(Self { client, addr, stealth: StealthConfig::none(), session_tried: false })
    }

    /// Connect with AUTH_SYS via an optional SOCKS5 proxy.
    pub(crate) async fn connect_with_auth_proxy(addr: SocketAddr, uid: u32, gid: u32, hostname: &str, proxy: Option<&str>) -> anyhow::Result<Self> {
        use crate::proto::auth::AuthSys;
        tracing::debug!(%addr, uid, gid, "NFSv4 direct connect (AUTH_SYS)");
        let opaque = AuthSys::new(uid, gid, hostname).to_opaque_auth(crate::proto::auth::next_stamp());
        let io = Self::connect_tcp(addr, proxy).await?;
        let client = Arc::new(nfs_v4::Nfs4Client::new(DirectTransport::with_auth(io, opaque, onc_rpc_client::rpc::opaque_auth::default())));
        Ok(Self { client, addr, stealth: StealthConfig::none(), session_tried: false })
    }

    /// Attach a stealth profile so each COMPOUND honors the configured pacing.
    ///
    /// Additive builder: the `connect*` constructors keep their signatures (used
    /// by the scanner, analyzer, `escape`, and version detection) and default to
    /// no stealth; callers with a configured `StealthConfig` chain this after
    /// connecting.
    #[must_use]
    pub(crate) fn with_stealth(mut self, stealth: StealthConfig) -> Self {
        self.stealth = stealth;
        self
    }

    /// The minor version this connection has ended up speaking: NFSv4.0, or
    /// NFSv4.1 once a server refused that.
    pub(crate) fn minor_version(&self) -> MinorVersion {
        self.client.minor_version()
    }

    /// Open an NFSv4.1 session on this connection, once. Returns whether the
    /// client is in a session afterwards.
    async fn enter_session(&mut self) -> bool {
        static PROBES: AtomicU64 = AtomicU64::new(0);
        if self.client.session().is_some() {
            return true;
        }
        if std::mem::replace(&mut self.session_tried, true) {
            return false;
        }
        // One client ID per probe connection: a shared owner with a fresh
        // verifier each time would have every probe discard the last one's
        // session from under it.
        let owner = format!("{}-probe-{}-{}", crate::proto::nfs4::PROBE_CLIENT_OWNER, std::process::id(), PROBES.fetch_add(1, Ordering::Relaxed));
        self.stealth.wait().await;
        match self.client.open_session(&SessionParams::new(owner, MinorVersion::V41)).await {
            Ok(_session) => {
                tracing::debug!(addr = %self.addr, "server has no NFSv4.0; continuing in an NFSv4.1 session");
                true
            },
            Err(e) => {
                tracing::debug!(addr = %self.addr, error = %e, "no NFSv4.1 session either");
                false
            },
        }
    }

    /// Send a COMPOUND containing `ops` and return the full response.
    ///
    /// NFSv4.0 with an empty tag, unless the server has no NFSv4.0: it says
    /// so with `NFS4ERR_MINOR_VERS_MISMATCH`, and the same operations are
    /// then sent in an NFSv4.1 session, as every later COMPOUND is. The
    /// results line up with `ops` either way.
    pub(crate) async fn compound(&mut self, ops: Vec<ArgOp>) -> anyhow::Result<CompoundRes> {
        tracing::debug!(addr = %self.addr, op_count = ops.len(), "NFSv4 COMPOUND");
        // Pace v4 traffic like the v2/v3 clients (Critical Design Rule 10).
        self.stealth.wait().await;
        if self.client.session().is_some() {
            return self.client.compound(ops).await.context("NFSv4 COMPOUND");
        }
        let res = self.client.compound(ops.clone()).await.context("NFSv4 COMPOUND")?;
        if res.nfs_status() == Nfs4Status::MinorVersMismatch && self.enter_session().await {
            self.stealth.wait().await;
            return self.client.compound(ops).await.context("NFSv4.1 COMPOUND");
        }
        Ok(res)
    }

    /// Send `ops` as NFSv4.1.
    ///
    /// The operations that set a session up or tear it down go as they are,
    /// alone in their COMPOUND (RFC 8881 sec. 18.35.3). Everything else
    /// needs a session, so one is opened first; if the server will not
    /// give one, the operations are sent bare and the server's refusal is
    /// the answer.
    pub(crate) async fn compound_v41(&mut self, ops: Vec<ArgOp>) -> anyhow::Result<CompoundRes> {
        tracing::debug!(addr = %self.addr, op_count = ops.len(), "NFSv4.1 COMPOUND");
        let sessionless = matches!(ops.as_slice(), [ArgOp::ExchangeId { .. } | ArgOp::CreateSession { .. } | ArgOp::DestroySession { .. } | ArgOp::BindConnToSession { .. } | ArgOp::DestroyClientid { .. }]);
        if !sessionless && self.enter_session().await {
            self.stealth.wait().await;
            return self.client.compound(ops).await.context("NFSv4.1 COMPOUND");
        }
        self.stealth.wait().await;
        self.client.compound_raw(MinorVersion::V41.as_u32(), ops).await.context("NFSv4.1 COMPOUND")
    }

    /// Retrieve the root file handle bytes via PUTROOTFH + GETFH.
    ///
    /// On success, the returned bytes can be used in subsequent PUTFH operations
    /// to avoid re-issuing the PUTROOTFH + LOOKUP chain on every call.
    pub(crate) async fn get_root_fh(&mut self) -> anyhow::Result<Vec<u8>> {
        let res = self.compound(vec![ArgOp::Putrootfh, ArgOp::Getfh]).await?;
        anyhow::ensure!(res.status == 0, "PUTROOTFH/GETFH failed: NFSv4 status={}", res.status);
        match res.results.get(1).map(|op| &op.data) {
            Some(ResOpData::Fh(fh)) => Ok(fh.clone()),
            _ => anyhow::bail!("GETFH result missing or wrong type"),
        }
    }

    /// Navigate to `components` starting from root, return the resulting FH.
    ///
    /// For root (`"/"`) pass an empty slice.
    /// For `"/etc"` pass `&["etc"]`.
    /// For `"/etc/nfs"` pass `&["etc", "nfs"]`.
    pub(crate) async fn lookup_fh(&mut self, components: &[&str]) -> anyhow::Result<Vec<u8>> {
        if components.is_empty() {
            return self.get_root_fh().await;
        }
        let mut b = CompoundBuilder::new().putrootfh();
        for &c in components {
            b = b.lookup(c);
        }
        let res = self.compound(b.getfh().build()).await?;
        anyhow::ensure!(res.status == 0, "LOOKUP failed: NFSv4 status={}", res.status);
        match res.results.last().map(|op| &op.data) {
            Some(ResOpData::Fh(fh)) => Ok(fh.clone()),
            _ => anyhow::bail!("GETFH result missing after LOOKUP chain"),
        }
    }

    /// List directory entries for the directory at `dir_fh`.
    ///
    /// Returns entry names excluding `"."` and `".."`.  Requests no inline
    /// attributes (`AttrRequest::empty`) to keep the response compact.
    ///
    /// NFSv4 READDIR is paginated (RFC 7530 S16.24): a directory larger than
    /// `maxcount` is returned across multiple calls, each ending with `eof=false`,
    /// and the client must resume from the last entry's cookie. This loops until
    /// `eof`, accumulating entries; a single READDIR would silently truncate large
    /// directories (the scanner and `escape` enumerate exports with it). The loop
    /// is bounded by `MAX_READDIR_ENTRIES` so a hostile server (DESIGN.md threat
    /// model) that never sets `eof` cannot spin or exhaust memory -- the same
    /// defence the v3 shell's `list_dir_v3` paging uses.
    ///
    pub(crate) async fn list_dir(&mut self, dir_fh: &[u8]) -> anyhow::Result<Vec<String>> {
        // Hard cap against a server that never signals eof (untrusted-server
        // hardening; mirrors the v3 shell readdir cap).
        const MAX_READDIR_ENTRIES: usize = 1_000_000;
        let mut names = Vec::new();
        // Bound on RAW entries seen (not the filtered `names`): a hostile server
        // can return non-empty pages whose entries are all "." / ".." with a
        // cycling cookie, which would never grow `names` and never break.
        let mut raw_seen: usize = 0;
        let mut cookie: u64 = 0;
        // RFC 7530 S16.24: first call sends cookieverf=0; subsequent calls echo
        // the server's verifier so it can detect directory mutations between pages.
        let mut cookieverf = [0u8; 8];
        loop {
            let ops = vec![ArgOp::Putfh(dir_fh.to_vec()), ArgOp::Readdir { cookie, cookieverf, dircount: 4096, maxcount: 65536, attr_request: AttrRequest::empty() }];
            let res = self.compound(ops).await?;
            anyhow::ensure!(res.status == 0, "READDIR failed: NFSv4 status={}", res.status);
            let (server_verf, entries, eof) = match res.results.get(1).map(|op| &op.data) {
                Some(ResOpData::Readdir { cookieverf, entries, eof }) => (*cookieverf, entries, *eof),
                _ => anyhow::bail!("READDIR result missing or wrong type"),
            };
            // Echo the server's verifier on the next continuation call.
            cookieverf = server_verf;
            // An empty page means no forward progress is possible (no cookie to
            // resume from); stop rather than re-issue the same request forever.
            let Some(last_cookie) = entries.last().map(|e| e.cookie) else { break };
            raw_seen = raw_seen.saturating_add(entries.len());
            for e in entries {
                if e.name != b"." && e.name != b".." {
                    names.push(String::from_utf8_lossy(&e.name).into_owned());
                }
            }
            if eof {
                break;
            }
            if raw_seen >= MAX_READDIR_ENTRIES {
                tracing::warn!(count = raw_seen, "NFSv4 READDIR hit entry cap; directory listing truncated");
                break;
            }
            // Resume from the last entry's cookie. If it did not advance, stop to
            // avoid an infinite loop on a misbehaving server.
            if last_cookie == cookie {
                break;
            }
            cookie = last_cookie;
        }
        Ok(names)
    }
}
