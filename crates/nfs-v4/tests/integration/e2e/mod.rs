//! The client, end to end, against the mock server.
//!
//! Each test connects a real transport to [`MockServer`](crate::mock::MockServer)
//! over an in-process stream and drives the client's public API. Every test
//! ends with [`MockServer::assert_clean`](crate::mock::MockServer::assert_clean):
//! nothing the client sent was malformed by the RFC's XDR.

mod callbacks;
mod pnfs;
mod sessions;
mod v40;
mod v42;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use nfs_v4::cb::{CallbackDispatcher, CbState};
use nfs_v4::{MinorVersion, Nfs4Client, SessionParams};
use onc_rpc_client::transport::tokio::TokioIo;
use onc_rpc_client::{DirectTransport, MuxTransport, RpcError, RpcTransport};
use tokio::io::DuplexStream;

use crate::mock::{Fs, MockServer, ROOT};

/// A client over one connection, one call at a time.
pub type Direct = Nfs4Client<DirectTransport<TokioIo<DuplexStream>>>;

/// The callback program number the tests register.
pub const CB_PROGRAM: u32 = 0x4000_0001;

/// A file whose bytes say where they are: byte `i` is `i mod 251`.
pub fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// The tree the tests run on:
///
/// ```text
/// /etc/hostname   "mockhost\n"
/// /etc/motd       "welcome\n"
/// /data/big       200,000 patterned bytes
/// /link           -> /etc/hostname
/// /empty/
/// ```
pub fn sample_fs() -> Fs {
    let mut fs = Fs::new();
    let etc = fs.add_dir(ROOT, "etc");
    let _ = fs.add_file(etc, "hostname", b"mockhost\n");
    let _ = fs.add_file(etc, "motd", b"welcome\n");
    let data = fs.add_dir(ROOT, "data");
    let _ = fs.add_file(data, "big", &pattern(200_000));
    let _ = fs.add(ROOT, "link", crate::mock::Kind::Symlink("/etc/hostname".into()), 0o777);
    let _ = fs.add_dir(ROOT, "empty");
    fs
}

/// A server over the sample tree.
pub fn server() -> MockServer {
    MockServer::new(sample_fs())
}

/// An NFSv4.0 client on a new connection.
pub fn direct(server: &MockServer) -> Direct {
    Nfs4Client::new(DirectTransport::new(TokioIo::new(server.connect())))
}

/// A client on a new connection with a session open, speaking `minor`.
pub async fn in_session(server: &MockServer, minor: MinorVersion) -> Direct {
    let client = direct(server);
    let _session = client.open_session(&SessionParams::new("e2e-client", minor)).await.expect("open a session");
    client
}

/// A client on a multiplexed connection that answers callbacks.
pub struct Muxed {
    pub client: Arc<Nfs4Client<MuxTransport>>,
    /// What the server has called back about.
    pub events: Arc<CbState>,
}

/// A client on a multiplexed connection, with a session whose backchannel
/// is that connection.
pub async fn muxed(server: &MockServer, minor: MinorVersion, owner: &str) -> Muxed {
    let events = Arc::new(CbState::new());
    let dispatcher = Arc::new(CallbackDispatcher::new(CB_PROGRAM, Arc::clone(&events)));
    let (reader, writer) = tokio::io::split(server.connect());
    let (transport, driver) = MuxTransport::with_callbacks(TokioIo::new(reader), TokioIo::new(writer), Arc::clone(&dispatcher) as Arc<dyn onc_rpc_client::CallbackService>);
    drop(tokio::spawn(driver.run()));
    let client = Arc::new(Nfs4Client::new(transport));
    let session = client.open_session(&SessionParams::new(owner, minor).with_backchannel(CB_PROGRAM)).await.expect("open a session");
    // The dispatcher answers only the sessions it has been told of.
    dispatcher.add_session(*session.session_id(), session.back_chan().maxrequests);
    // Several requests at once: a callback may overtake the reply it is about.
    events.watch_session(session);
    Muxed { client, events }
}

/// What a [`Faulty`] transport does with a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Pass it through.
    None,
    /// Fail without sending: the request never reaches the server.
    LoseRequest,
    /// Send it, let the server run it, and fail: the reply is lost.
    LoseReply,
    /// Send it twice and return the second reply, as a transport does that
    /// retransmits after losing the first reply.
    Retransmit,
}

/// A transport that loses and repeats calls as scripted.
pub struct Faulty<T> {
    inner: T,
    script: Mutex<VecDeque<Fault>>,
}

impl<T> Faulty<T> {
    pub fn new(inner: T) -> Self {
        Self { inner, script: Mutex::new(VecDeque::new()) }
    }

    /// Faults for the calls to come, in order; calls after them pass.
    pub fn then(&self, faults: &[Fault]) {
        self.script.lock().unwrap().extend(faults);
    }
}

fn lost() -> RpcError {
    RpcError::Io(std::io::Error::from(std::io::ErrorKind::ConnectionReset))
}

impl<T: RpcTransport<Error = RpcError> + Sync> RpcTransport for Faulty<T> {
    type Error = RpcError;

    async fn call<C, R>(&self, prog: u32, vers: u32, procedure: u32, args: &C) -> Result<R, RpcError>
    where
        C: onc_xdr::Pack + Send + Sync,
        R: onc_xdr::Unpack,
    {
        let fault = self.script.lock().unwrap().pop_front().unwrap_or(Fault::None);
        match fault {
            Fault::None => self.inner.call(prog, vers, procedure, args).await,
            Fault::LoseRequest => Err(lost()),
            Fault::LoseReply => {
                drop(self.inner.call::<C, R>(prog, vers, procedure, args).await);
                Err(lost())
            },
            Fault::Retransmit => {
                drop(self.inner.call::<C, R>(prog, vers, procedure, args).await);
                self.inner.call(prog, vers, procedure, args).await
            },
        }
    }

    async fn call_as<C, R>(&self, _cred: onc_rpc_client::rpc::opaque_auth<'static>, prog: u32, vers: u32, procedure: u32, args: &C) -> Result<R, RpcError>
    where
        C: onc_xdr::Pack + Send + Sync,
        R: onc_xdr::Unpack,
    {
        self.call(prog, vers, procedure, args).await
    }
}

/// A client over a transport that can be made to lose calls.
pub fn faulty(server: &MockServer) -> Nfs4Client<Faulty<DirectTransport<TokioIo<DuplexStream>>>> {
    Nfs4Client::new(Faulty::new(DirectTransport::new(TokioIo::new(server.connect()))))
}
