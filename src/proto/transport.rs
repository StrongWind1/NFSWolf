//! The pooled [`RpcTransport`] -- where all of nfswolf's connection policy lives.
//!
//! The protocol crates deliberately carry none: they describe wire formats and
//! nothing else. Everything that decides *how* a call reaches the server --
//! reusing connections, pacing them, giving up on a dead host, bounding a stall
//! -- is here, written once and shared by every NFS version rather than
//! reimplemented per client.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use onc_rpc_client::RpcError;
use onc_rpc_client::RpcTransport;
use onc_rpc_client::rpc::opaque_auth;
use onc_xdr::{Pack, Unpack};

use crate::proto::auth::Credential;
use crate::proto::circuit::CircuitBreaker;
use crate::proto::conn::ReconnectStrategy;
use crate::proto::pool::{ConnectionPool, PoolKey, PooledConnection};
use crate::util::stealth::StealthConfig;

/// Ceiling on how long a single RPC may take before the connection is written
/// off.
///
/// Without it a server that accepts the TCP connection and then stops
/// responding holds a pooled connection and its admission permit forever. The
/// pool starves while the circuit breaker, which is only consulted *before* a
/// call, stays blind to the fact that nothing is coming back. Bounding the wait
/// converts a stall into a transient failure the breaker can act on.
const RPC_TIMEOUT: Duration = Duration::from_secs(30);

/// How many times a call is sent again when its reply asks for that.
const RESEND_ATTEMPTS: u32 = 4;

/// The wait before the first resend; each later one is twice as long, 3.75 s
/// in all.
///
/// Long enough for what usually stands behind the request on a live server
/// (a cache being filled, a lock being given back), and short enough that a
/// sweep of many handles is not held up for minutes by a server that answers
/// every one of them this way.
const RESEND_FIRST_WAIT: Duration = Duration::from_millis(250);

/// Make `call`, and make it again while `again` says its reply asks for that.
///
/// A protocol can answer "not yet" inside a successful reply: NFSv3 does with
/// `NFS3ERR_JUKEBOX`, which tells the client to wait and send the request as
/// a new call (RFC 1813 sec. 2.6). Each attempt here is a call of its own.
/// Once the attempts are used up the last reply is returned as it is, so the
/// caller still sees the status. A call that fails outright is returned at
/// once: only a reply can ask.
async fn resend_while_asked<R, E, F, Fut>(first_wait: Duration, again: fn(&R) -> bool, call: F) -> Result<R, E>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<R, E>>,
{
    let mut wait = first_wait;
    for _ in 0..RESEND_ATTEMPTS {
        if let Some(settled) = settle(call().await, again) {
            return settled;
        }
        tracing::debug!(?wait, "the server asked for the request again");
        tokio::time::sleep(wait).await;
        wait = wait.saturating_mul(2);
    }
    call().await
}

/// The outcome of one attempt, unless it is a reply that asks to be asked
/// again. Taking the reply by value here keeps it out of the caller's wait:
/// a reply type need not be `Send` for the call to be.
fn settle<R, E>(outcome: Result<R, E>, again: fn(&R) -> bool) -> Option<Result<R, E>> {
    match outcome {
        Ok(reply) if again(&reply) => None,
        other => Some(other),
    }
}

/// An [`RpcTransport`] that draws connections from the shared pool and applies
/// nfswolf's resilience policy to every call.
#[derive(Clone)]
pub(crate) struct PooledTransport {
    pool: Arc<ConnectionPool>,
    pool_key: PoolKey,
    circuit: Arc<CircuitBreaker>,
    stealth: StealthConfig,
    credential: Credential,
    reconnect: ReconnectStrategy,
    /// When set, connections bypass MOUNT and go straight to this NFS port.
    direct_nfs_port: Option<u16>,
    /// The fastest reply any call through this transport, or through one
    /// derived from it for another identity, has had: microseconds, or
    /// `u64::MAX` before the first.
    fastest_reply: Arc<AtomicU64>,
}

impl std::fmt::Debug for PooledTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PooledTransport").field("pool_key", &self.pool_key).finish_non_exhaustive()
    }
}

impl PooledTransport {
    /// Build a transport that mounts its export through MOUNT.
    pub(crate) fn new(pool: Arc<ConnectionPool>, pool_key: PoolKey, circuit: Arc<CircuitBreaker>, stealth: StealthConfig, credential: Credential, reconnect: ReconnectStrategy) -> Self {
        Self { pool, pool_key, circuit, stealth, credential, reconnect, direct_nfs_port: None, fastest_reply: Arc::new(AtomicU64::new(u64::MAX)) }
    }

    /// Build a transport that bypasses MOUNT and talks to `nfs_port` directly.
    pub(crate) fn new_direct(pool: Arc<ConnectionPool>, pool_key: PoolKey, circuit: Arc<CircuitBreaker>, stealth: StealthConfig, credential: Credential, reconnect: ReconnectStrategy, nfs_port: u16) -> Self {
        Self { pool, pool_key, circuit, stealth, credential, reconnect, direct_nfs_port: Some(nfs_port), fastest_reply: Arc::new(AtomicU64::new(u64::MAX)) }
    }

    /// The server this transport talks to.
    pub(crate) const fn addr(&self) -> SocketAddr {
        self.pool_key.host
    }

    /// The identity calls are issued under.
    pub(crate) const fn uid(&self) -> u32 {
        self.pool_key.uid
    }

    /// The primary group calls are issued under.
    pub(crate) const fn gid(&self) -> u32 {
        self.pool_key.gid
    }

    /// The credential calls are issued under.
    pub(crate) const fn credential(&self) -> &Credential {
        &self.credential
    }

    /// Whether a delay is configured before every call (`--delay`,
    /// `--jitter`).
    pub(crate) fn paced(&self) -> bool {
        self.stealth.is_active()
    }

    /// The fastest reply seen so far: about the round trip to the server,
    /// since the smallest calls cost it almost nothing else. `None` before
    /// the first reply.
    pub(crate) fn round_trip(&self) -> Option<Duration> {
        match self.fastest_reply.load(Ordering::Relaxed) {
            u64::MAX => None,
            micros => Some(Duration::from_micros(micros)),
        }
    }

    /// Note how long a call took from request to reply, on a connection
    /// that was already open.
    fn note_reply(&self, took: Duration) {
        let micros = u64::try_from(took.as_micros()).unwrap_or(u64::MAX - 1).min(u64::MAX - 1);
        let _ = self.fastest_reply.fetch_min(micros, Ordering::Relaxed);
    }

    /// Derive a transport identical to this one but under a different identity.
    ///
    /// `uid` and `gid` are part of the pool key, so the derived transport draws
    /// from a different connection set. That is deliberate: a pooled connection
    /// carries a credential, and handing one back to a caller expecting a
    /// different identity would silently issue calls as the wrong user.
    pub(crate) fn with_credential(&self, credential: Credential, uid: u32, gid: u32) -> Self {
        let mut next = self.clone();
        next.pool_key.uid = uid;
        next.pool_key.gid = gid;
        next.credential = credential;
        next
    }

    /// Check out one connection, honouring the breaker and the stealth delay.
    pub(crate) async fn checkout(&self) -> anyhow::Result<PooledConnection> {
        let addr = self.pool_key.host;
        self.circuit.check(addr)?;
        self.stealth.wait().await;
        match self.pool.checkout_for(self.pool_key.clone(), self.credential.clone(), self.reconnect, self.direct_nfs_port).await {
            Ok(conn) => Ok(conn),
            Err(e) => {
                // A connection that could not be established is usually the
                // outage the breaker exists to notice -- without this a dead
                // host is retried at full rate forever.
                //
                // But checkout also performs the MOUNT exchange, and a MOUNT
                // denial is an authorization decision, not an outage. Counting
                // it would violate the same rule the RPC path is careful about:
                // probe an export we are not on the host list for, and ten
                // denials open a breaker keyed on the address alone, which then
                // refuses every *other* export on that host -- including the
                // ones we can reach. That is the tool giving up exactly when it
                // started learning something.
                if !is_authorization_denial(&e) {
                    self.circuit.record_failure(addr);
                }
                Err(e)
            },
        }
    }

    /// Record an RPC outcome, release the connection, and surface the result.
    ///
    /// Takes `conn` by value so the pool admission permit is freed the moment
    /// the outcome is known, rather than lingering to the end of the caller.
    fn finish<T>(&self, mut conn: PooledConnection, timed: Result<Result<T, RpcError>, tokio::time::error::Elapsed>) -> Result<T, RpcError> {
        let addr = self.pool_key.host;
        match timed {
            Ok(res) => {
                Self::update_circuit(&self.circuit, &mut conn, res.as_ref(), addr);
                drop(conn);
                res
            },
            Err(_elapsed) => {
                // The reply may be half-read, so the stream is desynchronised
                // regardless of what the server does next.
                //
                // Poisoning also covers a second case: a timeout cancels the
                // future mid-flight, so a `call_as` that was running under a
                // borrowed identity never reaches its restore. Discarding the
                // connection is what stops that identity leaking to whoever
                // checks it out next.
                conn.poison();
                self.circuit.record_failure(addr);
                drop(conn);
                Err(RpcError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, format!("RPC timed out after {RPC_TIMEOUT:?}"))))
            },
        }
    }

    /// Classify an RPC outcome for the breaker and the connection.
    ///
    /// The two judgements here are the reason this logic lives in one place.
    ///
    /// **Which errors poison the connection.** `is_connection_reusable()`
    /// answers that: the non-reusable set is `{Io, FragmentedReply,
    /// UnexpectedXid}`. Each leaves the socket unusable -- dead, stopped before
    /// an oversized reply's body, or one reply out of step -- so it must be
    /// discarded rather than requeued.
    ///
    /// **Which errors trip the breaker.** Only `Io`. `FragmentedReply` means
    /// the server sent a reply larger than the client's limit; that is a fault
    /// in one reply, not evidence the host is down, and counting it would let
    /// a single oversized reply wedge every subsequent small `GETATTR` to that
    /// host. Reusable protocol errors -- auth rejection, program or procedure
    /// mismatch, garbage args, XDR faults -- leave the transport intact and are
    /// denials rather than outages.
    ///
    /// NFS status errors such as `NFS3ERR_ACCES` never reach here as errors at
    /// all: they arrive inside a successful RPC reply, so they land in the `Ok`
    /// arm. That is deliberate. A permission denial during a UID sweep is the
    /// expected result, and letting it trip the breaker would make the tool
    /// stop probing precisely when it started finding things.
    fn update_circuit<T>(circuit: &CircuitBreaker, conn: &mut PooledConnection, res: Result<&T, &RpcError>, addr: SocketAddr) {
        match res {
            Ok(_) => circuit.record_success(addr),
            Err(e) => {
                if !e.is_connection_reusable() {
                    conn.poison();
                }
                if matches!(e, RpcError::Io(_)) {
                    circuit.record_failure(addr);
                }
            },
        }
    }
}

/// Whether a checkout failure was the server refusing us rather than failing.
///
/// MOUNT answers a denial with a status code, so the exchange completed and the
/// host is demonstrably alive. Only a genuine transport fault should feed the
/// breaker.
fn is_authorization_denial(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| cause.downcast_ref::<nfs_mount::MountError<RpcError>>().is_some_and(nfs_mount::MountError::is_denial))
}

/// Flatten a checkout failure into the transport's error type.
///
/// `anyhow::Error`'s `Display` prints only the outermost context, so the
/// alternate form is used to keep the whole chain. That chain is the diagnosis:
/// a checkout failure is usually `MNT3ERR_ACCES` three levels down, which is
/// what tells an operator to retry from a privileged port rather than that the
/// host is unreachable.
fn checkout_error(e: &anyhow::Error) -> RpcError {
    RpcError::Io(std::io::Error::other(format!("{e:#}")))
}

impl RpcTransport for PooledTransport {
    type Error = RpcError;
    async fn call<C, R>(&self, prog: u32, vers: u32, procedure: u32, args: &C) -> Result<R, RpcError>
    where
        C: Pack + Send + Sync,
        R: Unpack,
    {
        let prog_name = onc_rpcbind::program_name(prog).unwrap_or("unknown");
        tracing::debug!(program = prog_name, version = vers, procedure, "RPC call");
        let mut conn = self.checkout().await.map_err(|e| checkout_error(&e))?;
        let sent = Instant::now();
        let timed = tokio::time::timeout(RPC_TIMEOUT, conn.call::<C, R>(prog, vers, procedure, args)).await;
        if matches!(timed, Ok(Ok(_))) {
            self.note_reply(sent.elapsed());
        }
        self.finish(conn, timed)
    }
    /// The call, sent again while its reply asks for that.
    ///
    /// Every attempt goes through [`call`](Self::call): its own connection
    /// from the pool, its own transaction ID, the breaker check and the
    /// stealth delay before it. The wait between attempts holds no connection
    /// and no pool permit.
    async fn call_checked<C, R>(&self, prog: u32, vers: u32, procedure: u32, args: &C, again: fn(&R) -> bool) -> Result<R, RpcError>
    where
        C: Pack + Send + Sync,
        R: Unpack,
    {
        resend_while_asked(RESEND_FIRST_WAIT, again, || self.call::<C, R>(prog, vers, procedure, args)).await
    }
    async fn call_as<C, R>(&self, cred: opaque_auth<'static>, prog: u32, vers: u32, procedure: u32, args: &C) -> Result<R, RpcError>
    where
        C: Pack + Send + Sync,
        R: Unpack,
    {
        let prog_name = onc_rpcbind::program_name(prog).unwrap_or("unknown");
        tracing::debug!(program = prog_name, version = vers, procedure, "RPC call_as");
        let mut conn = self.checkout().await.map_err(|e| checkout_error(&e))?;
        let timed = tokio::time::timeout(RPC_TIMEOUT, conn.call_as::<C, R>(cred, prog, vers, procedure, args)).await;
        self.finish(conn, timed)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU32;

    use super::*;

    /// A reply carrying a status, as a protocol's result does.
    #[derive(Debug, PartialEq, Eq)]
    struct Reply(u32);

    /// The status that asks again, standing in for `NFS3ERR_JUKEBOX`.
    const ASK_AGAIN: u32 = 10_008;

    fn asks_again(reply: &Reply) -> bool {
        reply.0 == ASK_AGAIN
    }

    /// A call answered "ask again" a few times and then served is served:
    /// each attempt is a call of its own (RFC 1813 sec. 2.6).
    #[tokio::test]
    async fn a_reply_that_asks_again_is_asked_again() {
        let calls = AtomicU32::new(0);
        let served: Result<Reply, std::io::Error> = resend_while_asked(Duration::from_millis(1), asks_again, async || Ok(Reply(if calls.fetch_add(1, Ordering::SeqCst) < 2 { ASK_AGAIN } else { 0 }))).await;
        assert_eq!(served.ok(), Some(Reply(0)));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    /// A server that never gets there has its last reply passed on, status
    /// and all, after the first attempt and every resend.
    #[tokio::test]
    async fn a_reply_is_not_asked_for_forever() {
        let calls = AtomicU32::new(0);
        let reply: Result<Reply, std::io::Error> = resend_while_asked(Duration::from_millis(1), asks_again, async || {
            let _ = calls.fetch_add(1, Ordering::SeqCst);
            Ok(Reply(ASK_AGAIN))
        })
        .await;
        assert_eq!(reply.ok(), Some(Reply(ASK_AGAIN)));
        assert_eq!(calls.load(Ordering::SeqCst), RESEND_ATTEMPTS + 1);
    }

    /// Any other reply, and any failure of the call itself, is returned at
    /// once: only a reply can ask to be asked again.
    #[tokio::test]
    async fn nothing_else_is_sent_again() {
        let calls = AtomicU32::new(0);
        let refused: Result<Reply, std::io::Error> = resend_while_asked(Duration::from_millis(1), asks_again, async || {
            let _ = calls.fetch_add(1, Ordering::SeqCst);
            Ok(Reply(13))
        })
        .await;
        assert_eq!((refused.ok(), calls.load(Ordering::SeqCst)), (Some(Reply(13)), 1));

        let calls = AtomicU32::new(0);
        let failed: Result<Reply, std::io::Error> = resend_while_asked(Duration::from_millis(1), asks_again, async || {
            let _ = calls.fetch_add(1, Ordering::SeqCst);
            Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset))
        })
        .await;
        assert!(failed.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
