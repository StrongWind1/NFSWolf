//! Provides wrappers for tokio's types

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead as TokioAsyncRead, AsyncWrite as TokioAsyncWrite};
use tokio::net::{TcpSocket, TcpStream};

use crate::transport::io::{AsyncRead, AsyncWrite};
use crate::transport::net::Connector;

/// Wrapper for Tokio types
///
/// Wraps a Tokio's [`AsyncRead`](TokioAsyncRead) and [`AsyncWrite`](TokioAsyncWrite) implementor
/// to provide an [`AsyncRead`] and [`AsyncWrite`] implementation.
#[derive(Debug)]
pub struct TokioIo<T>(T);

impl<T> TokioIo<T> {
    /// Wrap a tokio stream so it satisfies this crate's I/O traits.
    pub const fn new(inner: T) -> Self {
        Self(inner)
    }
}

impl<T> AsyncRead for TokioIo<T>
where
    T: TokioAsyncRead + Unpin + Send,
{
    async fn async_read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        tokio::io::AsyncReadExt::read(&mut self.0, buf).await
    }
}

impl<T> AsyncWrite for TokioIo<T>
where
    T: TokioAsyncWrite + Unpin + Send,
{
    async fn async_write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        tokio::io::AsyncWriteExt::write(&mut self.0, buf).await
    }

    async fn async_flush(&mut self) -> std::io::Result<()> {
        tokio::io::AsyncWriteExt::flush(&mut self.0).await
    }
}

/// Connector for Tokio
///
/// Connects to a host and port using Tokio's [`TcpStream`], with Nagle's
/// algorithm disabled (`TCP_NODELAY`). RPC is request/response: with Nagle on,
/// the final partial segment of a large request waits for the peer to
/// acknowledge the segments before it, which the peer's delayed ACK can hold
/// back by tens of milliseconds. The Linux kernel's own RPC client sets the
/// option for the same reason.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioConnector;

impl Connector for TokioConnector {
    type Connection = TokioIo<TcpStream>;

    async fn connect(&self, addr: SocketAddr) -> std::io::Result<Self::Connection> {
        let stream = TcpStream::connect(addr).await?;
        stream.set_nodelay(true)?;
        Ok(TokioIo::new(stream))
    }

    async fn connect_with_port(&self, addr: SocketAddr, local_port: u16) -> std::io::Result<Self::Connection> {
        let (socket, local_addr) = if addr.is_ipv4() { (TcpSocket::new_v4()?, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), local_port)) } else { (TcpSocket::new_v6()?, SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), local_port)) };
        // A port a connection was just closed from stays in TIME_WAIT for a
        // minute, and bind() refuses it unless both sockets asked for this.
        // A client that takes its source ports from a small range -- the
        // few hundred below 1024, for a server that checks -- runs out of
        // them after a few dozen connections, in one process or across
        // several run one after another.
        socket.set_reuseaddr(true)?;
        socket.bind(local_addr)?;

        let stream = match socket.connect(addr).await {
            Ok(stream) => stream,
            // With the option set, bind() no longer refuses a port that a
            // live connection to this destination is using; connect() does.
            // To the caller it is the same thing: the port is taken.
            Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => return Err(std::io::Error::new(std::io::ErrorKind::AddrInUse, e)),
            Err(e) => return Err(e),
        };
        stream.set_nodelay(true)?;
        Ok(TokioIo::new(stream))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt as _;
    use tokio::net::TcpListener;

    use super::*;

    /// A local port nothing is using: the system picks it, and it is given
    /// back at once.
    async fn free_port() -> u16 {
        TcpListener::bind("127.0.0.1:0").await.expect("bind").local_addr().expect("address").port()
    }

    /// A listener that keeps every connection until its peer closes it.
    async fn listener() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        drop(tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                drop(tokio::spawn(async move {
                    let mut sink = [0u8; 16];
                    while sock.read(&mut sink).await.is_ok_and(|read| read > 0) {}
                }));
            }
        }));
        addr
    }

    /// The side that closes a connection first keeps its port in `TIME_WAIT`
    /// for a minute. A client with a small range of source ports to choose
    /// from has to be able to use one again before that.
    #[tokio::test]
    async fn a_source_port_is_bound_again_right_after_its_connection_closed() {
        let addr = listener().await;
        let port = free_port().await;
        for round in 0..3 {
            let io = TokioConnector.connect_with_port(addr, port).await.unwrap_or_else(|e| panic!("round {round}: {e}"));
            drop(io);
            // Let the close finish on both sides, so the port is in
            // TIME_WAIT and not half-way there.
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    /// A port a live connection to the same destination is using cannot
    /// carry a second one. Callers are told the port is in use, which is
    /// what they move to the next port for.
    #[tokio::test]
    async fn a_source_port_with_a_live_connection_is_in_use() {
        let addr = listener().await;
        let port = free_port().await;
        let _held = TokioConnector.connect_with_port(addr, port).await.expect("first connection");
        let second = TokioConnector.connect_with_port(addr, port).await;
        assert_eq!(second.err().map(|e| e.kind()), Some(std::io::ErrorKind::AddrInUse));
    }
}
