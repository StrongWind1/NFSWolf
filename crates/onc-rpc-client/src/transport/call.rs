//! The [`RpcTransport`] seam.
//!
//! Everything above this trait speaks in protocol terms -- procedures,
//! arguments, results. Everything below it speaks in transport terms --
//! sockets, retries, timeouts, connection reuse. A protocol client written
//! against `RpcTransport` therefore carries no policy at all, and the same
//! client works whether it is talking over one plain socket or a pooled,
//! rate-limited, circuit-broken connection farm.
//!
//! That split is what lets each NFS version ship as a library that is useful on
//! its own while a tool layers its own connection management underneath.

use onc_xdr::{Pack, Unpack};

use crate::rpc::opaque_auth;

/// Something that can issue an ONC RPC call.
///
/// Implementors decide how the call reaches the server. Two ship with this
/// workspace: [`DirectTransport`](super::direct::DirectTransport), which owns a
/// single connection and applies no policy, and NFSWolf's own pooled transport,
/// which adds connection reuse, circuit breaking, and pacing.
///
/// Takes `&self` rather than `&mut self` so a client can be shared across tasks
/// behind an `Arc` without the caller threading a lock through every call site.
pub trait RpcTransport: Send + Sync {
    /// Error type this transport reports.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Issue one RPC call against `(prog, vers, procedure)`.
    fn call<C, R>(&self, prog: u32, vers: u32, procedure: u32, args: &C) -> impl Future<Output = Result<R, Self::Error>> + Send
    where
        C: Pack + Send + Sync,
        R: Unpack;

    /// Issue a call whose reply may itself ask for the call to be made again.
    ///
    /// Some protocols answer "not yet, ask again" inside a reply that is a
    /// success as far as RPC is concerned: NFSv3's `NFS3ERR_JUKEBOX` is one
    /// (RFC 1813 sec. 2.6). The protocol client knows which replies those are
    /// and which requests are safe to send twice, and says so through `again`.
    /// Whether to act on it, how often and after how long is the transport's
    /// decision, because retrying is policy.
    ///
    /// The default sends the call once and returns what comes back, `again`
    /// unconsulted, so a transport with no retry policy needs nothing more. A
    /// transport that has one sends the call again, as a new call with a new
    /// transaction ID, while `again` returns true for the reply.
    fn call_checked<C, R>(&self, prog: u32, vers: u32, procedure: u32, args: &C, _again: fn(&R) -> bool) -> impl Future<Output = Result<R, Self::Error>> + Send
    where
        C: Pack + Send + Sync,
        R: Unpack,
    {
        self.call(prog, vers, procedure, args)
    }

    /// Issue one call under a different credential, restoring the transport's
    /// own credential afterwards.
    ///
    /// AUTH_SYS re-sends the caller's asserted identity with every request
    /// rather than establishing it once, so the identity can change between
    /// calls on a live connection. That is what makes it practical to sweep a
    /// UID range over a single TCP session instead of reconnecting for each
    /// candidate.
    ///
    /// Implementations must restore the previous credential even when the call
    /// fails, so a shared or pooled connection is never left carrying a
    /// borrowed identity.
    fn call_as<C, R>(&self, cred: opaque_auth<'static>, prog: u32, vers: u32, procedure: u32, args: &C) -> impl Future<Output = Result<R, Self::Error>> + Send
    where
        C: Pack + Send + Sync,
        R: Unpack;
}
