//! NFSv4 for nfswolf: both direct (probe) and pooled (shell) clients.
//!
//! The wire types live in `nfs_v4`; this module provides:
//!
//! - `Nfs4DirectClient` (in `compound.rs`): pool-free, single-connection client
//!   for scanner, analyzer and `escape` probes. Manages its own TCP socket,
//!   proxy tunnelling, and stealth pacing.
//!
//! - `Nfs4Client` (type alias below): the library client bound to
//!   `PooledTransport`, giving the v4 shell circuit breaking, connection reuse,
//!   stealth pacing, and zero-round-trip credential swaps -- the same policy the
//!   v2 and v3 shells use.
//!
//! NFSv4.0 has no session state (v4.1 adds sessions via RFC 8881), so each
//! COMPOUND is independent and pooling is safe: the clientid and open
//! stateids that file creation uses belong to the client, not to a connection.
//!
//! Even when a server primarily serves NFSv3, the v4 endpoint is often active
//! on the same port (2049) and answers questions v3 cannot:
//!
//! - SECINFO reports the authentication flavors a directory actually accepts,
//!   per-directory rather than per-export.
//! - The pseudo-filesystem exposes export boundaries via fsid changes.
//! - READDIR still works when the v3 endpoint is filtered.
//!
//! READ, WRITE and SETATTR use the special stateids (RFC 7530 sec. 9.1.4.3);
//! only file creation sets up a clientid (SETCLIENTID) for its OPEN(CREATE)
//! and CLOSE (see `shell::v4`). LOCK, delegations, and the v4.1 session
//! machinery are out of scope; see `nfs_v4` for the operations that are covered.

/// NFSv4 wire types live in the protocol crate; re-exported under the name
/// call sites already use.
pub(crate) use nfs_v4::wire as types;

pub(crate) mod compound;

// ---------------------------------------------------------------------------
// Pooled NFSv4 client  --  mirrors proto::nfs2 and proto::nfs3
// ---------------------------------------------------------------------------

/// An NFSv4 client issuing calls through nfswolf's pooled transport.
///
/// Unlike `Nfs4DirectClient` (single raw TCP socket, used by the scanner,
/// analyzer and `escape`), this type gets circuit breaking, connection reuse,
/// stealth pacing, and zero-round-trip credential swaps -- the same policy
/// surface as `proto::nfs3::Nfs3Client`.
pub(crate) type Nfs4Client = nfs_v4::Nfs4Client<crate::proto::transport::PooledTransport>;

/// Hostname presented when no AUTH_SYS credential is configured.
///
/// Advisory on Linux knfsd, which logs it without using it for access control.
pub(crate) const DEFAULT_MACHINENAME: &str = "nfswolf";

/// The client owner and verifier nfswolf's `EXCHANGE_ID` probes present
/// (RFC 8881 sec. 18.35). The verifier never changes, so a server that has
/// seen a probe before sees the same client incarnation again and discards
/// no state on its account.
pub(crate) const PROBE_CLIENT_OWNER: &str = "nfswolf";
pub(crate) const PROBE_CLIENT_VERIFIER: [u8; 8] = *b"nfswolf\0";

/// Accessors the binary needs on a pooled NFSv4 client.
///
/// `Nfs4Client` lives in the protocol crate and knows nothing about pools, so
/// these forward to the transport underneath. An extension trait rather than
/// wrapper methods keeps the call sites reading the same as the v2/v3 paths.
pub(crate) trait PooledNfs4 {
    /// Identity calls are issued under.
    fn uid(&self) -> u32;
    /// Primary group calls are issued under.
    fn gid(&self) -> u32;
    /// Hostname presented in the AUTH_SYS credential.
    fn machinename(&self) -> &str;
    /// Groups in the AUTH_SYS credential, primary GID first (`--gid` plus
    /// `--aux-gids`); empty for any other credential flavor.
    fn groups(&self) -> Vec<u32>;
    /// Same connection settings, different identity.
    ///
    /// `uid` and `gid` also select the pool key, so the returned client draws
    /// from a connection set carrying that identity. Zero round trips: the new
    /// transport just targets a different pool key, so credential changes in the
    /// v4 shell no longer require a TCP reconnect.
    fn with_credential(&self, credential: crate::proto::auth::Credential, uid: u32, gid: u32) -> Self;
}

impl PooledNfs4 for Nfs4Client {
    fn uid(&self) -> u32 {
        self.transport().uid()
    }

    fn gid(&self) -> u32 {
        self.transport().gid()
    }

    fn machinename(&self) -> &str {
        // Same rationale as PooledNfs3: avoid a blank machinename on the wire.
        self.transport().credential().as_sys().map_or(DEFAULT_MACHINENAME, |a| a.machinename.as_str())
    }

    fn groups(&self) -> Vec<u32> {
        self.transport().credential().as_sys().map_or_else(Vec::new, |a| a.gids.clone())
    }

    fn with_credential(&self, credential: crate::proto::auth::Credential, uid: u32, gid: u32) -> Self {
        // The same NFSv4 client under another identity: in NFSv4.1 and 4.2
        // that means the same session, whose slots the two then share.
        self.with_transport(self.transport().with_credential(credential, uid, gid))
    }
}

/// Lease period assumed when the server does not report one (RFC 7530
/// sec. 5.8.1.11 gives no default; 90 s is what knfsd uses).
const DEFAULT_LEASE: std::time::Duration = std::time::Duration::from_secs(90);

/// An NFSv4.1 or 4.2 session on a pooled client, kept alive until closed.
///
/// A session's lease runs out unless the client keeps sending SEQUENCE
/// (RFC 8881 sec. 8.3), and with the lease goes the session. A task renews
/// it a few times per lease period, as every NFSv4.1 client does; if it
/// finds the session gone anyway -- the server restarted, or forgot the
/// client -- it opens a new one, so the commands after it keep working.
#[derive(Debug)]
pub(crate) struct SessionGuard {
    client: std::sync::Arc<Nfs4Client>,
    minor: nfs_v4::MinorVersion,
    keepalive: tokio::task::JoinHandle<()>,
}

impl SessionGuard {
    /// Open a session speaking `minor` on `client`: `EXCHANGE_ID`,
    /// `CREATE_SESSION`, `RECLAIM_COMPLETE`.
    ///
    /// Every client sharing `client`'s state -- the per-identity clients
    /// `with_credential` makes -- runs in the session from then on.
    pub(crate) async fn open(client: &std::sync::Arc<Nfs4Client>, minor: nfs_v4::MinorVersion) -> anyhow::Result<Self> {
        static INSTANCES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        // Unique per run and per session, so that two shells from one host
        // are two clients to the server and neither discards the other's
        // state.
        let owner = format!("{}-{}-{}", client.machinename(), std::process::id(), INSTANCES.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
        let session = client.open_session(&nfs_v4::SessionParams::new(owner, minor)).await.map_err(|e| anyhow::anyhow!("could not open an {minor} session: {e}"))?;
        let lease = Self::lease_period(client).await;
        // The lease says how often an idle session has to be heard from; an
        // operator pacing traffic wants to know.
        tracing::info!(%minor, slots = session.slot_count(), lease_secs = lease.as_secs(), renew_every_secs = (lease / 3).as_secs(), "NFSv4 session opened");
        let keepalive = tokio::spawn(Self::keep_alive(std::sync::Arc::clone(client), lease / 3));
        Ok(Self { client: std::sync::Arc::clone(client), minor, keepalive })
    }

    /// The server's lease period (`lease_time`, RFC 7530 sec. 5.8.1.11).
    async fn lease_period(client: &Nfs4Client) -> std::time::Duration {
        use nfs_v4::wire::{ArgOp, AttrRequest, ResOpData};
        let ops = vec![ArgOp::Putrootfh, ArgOp::Getattr(AttrRequest::of(&[nfs_v4::attr::FATTR4_LEASE_TIME]))];
        match client.compound(ops).await.ok().and_then(|res| res.results.into_iter().nth(1)).map(|op| op.data) {
            Some(ResOpData::Getattr(attrs)) => attrs.lease_time.filter(|secs| *secs > 0).map_or(DEFAULT_LEASE, |secs| std::time::Duration::from_secs(u64::from(secs))),
            _ => DEFAULT_LEASE,
        }
    }

    /// Renew the lease every `period`, and replace the session if it is
    /// found gone.
    async fn keep_alive(client: std::sync::Arc<Nfs4Client>, period: std::time::Duration) {
        let period = period.max(std::time::Duration::from_secs(1));
        loop {
            tokio::time::sleep(period).await;
            // In a session, an empty COMPOUND is a SEQUENCE by itself: all
            // that renewing the lease takes.
            match client.compound(Vec::new()).await {
                Ok(res) if res.nfs_status().is_session_error() => match client.recover_session().await {
                    Ok(nfs_v4::SessionRecovery::SessionReplaced) => tracing::info!("NFSv4 session was gone; opened a new one"),
                    Ok(nfs_v4::SessionRecovery::ClientReplaced) => {
                        // The server no longer knew this client. Nothing is
                        // held across commands, so there is nothing to
                        // reclaim: say so, or the server allows no opens.
                        if let Err(e) = client.reclaim_complete(false).await {
                            tracing::warn!(error = %e, "RECLAIM_COMPLETE on the new NFSv4 session failed");
                        }
                        tracing::warn!("the NFSv4 server forgot this client; opened a new session");
                    },
                    Err(e) => tracing::warn!(error = %e, "could not replace the lost NFSv4 session"),
                },
                Ok(_) => {},
                // The transport's own policy deals with a connection that
                // is down; the next round tries again.
                Err(e) => tracing::debug!(error = %e, "NFSv4 lease renewal did not get through"),
            }
        }
    }

    /// Close the session and forget the client ID on the server. Best
    /// effort: a server that has already let go of them is not an error.
    pub(crate) async fn close(self) {
        self.keepalive.abort();
        let clientid = self.client.session().map(|session| session.clientid());
        if let Err(e) = self.client.close_session().await {
            tracing::debug!(error = %e, "DESTROY_SESSION failed");
        }
        if let Some(clientid) = clientid
            && let Err(e) = self.client.destroy_clientid(clientid, self.minor).await
        {
            tracing::debug!(error = %e, "DESTROY_CLIENTID failed");
        }
    }
}
