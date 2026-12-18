//! The IPv4 accept loops at 0x2afae20 and 0x2cc02d0 in node #115.

use std::{future::Future, io, net::SocketAddr};

use anyhow::{Result, bail};
use tokio::net::TcpListener;

use super::{ACCEPT_RETRY_SLEEP_SECS, asynchronous::Stream, listener};

pub struct Listener {
    inner: TcpListener,
    requested_port: u16,
}

impl Listener {
    /// Retry binding the same address every two seconds.
    pub async fn bind(address: impl Into<SocketAddr>) -> Self {
        let address = address.into();
        listener::AsyncSleepRetry::bind(|| Self::bind_once(address))
            .forever()
            .await
    }

    // At 0x2a649f1 the port comes from the input address, even on a
    // successful bind. The retry result carries both fields together.
    async fn bind_once(address: SocketAddr) -> Result<Self> {
        Ok(Self {
            inner: TcpListener::bind(address).await?,
            requested_port: address.port(),
        })
    }

    pub(super) fn into_inner(self) -> TcpListener {
        self.inner
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    /// Wait for an IPv4 peer. A failed accept or rejected address triggers
    /// the one-second wait. Dropping the future leaves the listener usable.
    pub async fn accept(&self) -> (Stream, SocketAddr) {
        accept_loop(|| self.accept_once(), listener::sleep_seconds).await
    }

    async fn accept_once(&self) -> Result<(Stream, SocketAddr)> {
        // Tokio handles WouldBlock by returning to the readiness loop.
        let (socket, peer) = self.inner.accept().await?;
        attach(socket, peer, self.requested_port)
    }
}

fn attach<S>(socket: S, peer: SocketAddr, requested_port: u16) -> Result<(Stream<S>, SocketAddr)> {
    let SocketAddr::V4(v4) = peer else {
        bail!("ip not v4");
    };
    // 0x2afb7b5 loads the local port separately from the packed peer.
    Ok((Stream::new(socket, *v4.ip(), requested_port), peer))
}

async fn accept_loop<T, F, D>(mut accept: impl FnMut() -> F, mut wait: impl FnMut(f64) -> D) -> T
where
    F: Future<Output = Result<T>>,
    D: Future<Output = ()>,
{
    loop {
        match accept().await {
            Ok(value) => return value,
            Err(error) => {
                // 0x2afb0cd..0x2afb165 retains the error across suspension.
                wait(ACCEPT_RETRY_SLEEP_SECS).await;
                drop(error);
            }
        }
    }
}

#[cfg(test)]
mod tests;
