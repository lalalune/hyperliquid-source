//! Accept loop of a node port: node #115 0x2cc02d0. Only compiled; no socket is opened.
use std::{future::Future, hint::black_box, net::SocketAddr};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod delay {
    use std::time::Duration;

    // The generic argument is the form found in RE-012-node115-listen-bind-delay.
    async fn wait<D: Into<f64>>(seconds: D) {
        tokio::time::sleep(Duration::from_secs_f64(seconds.into())).await;
    }

    pub async fn sleep_seconds(seconds: f64) {
        match &seconds {
            0.0 => (),
            delay => wait(*delay).await,
        }
    }
}

pub mod tcp_listener {
    use super::*;
    use std::net::IpAddr;
    use transport::Stream;

    pub struct TcpListener {
        inner: tokio::net::TcpListener,
        port: u16,
    }

    impl TcpListener {
        pub async fn accept(&self) -> anyhow::Result<(Stream, SocketAddr)> {
            let (stream, peer) = self.inner.accept().await?;
            let ip = match peer.ip() {
                IpAddr::V6(_) => return Err(anyhow::Error::msg("ip not v4")),
                IpAddr::V4(ip) => ip,
            };
            Ok((Stream::new(stream, ip, self.port), peer))
        }
    }
}

pub mod node_port {
    use super::*;
    use transport::Stream;

    // The label travels with the listener across retries. Its consumer is opaque.
    fn failed(_: &anyhow::Error, _: &str) {}

    pub async fn accept(listener: &tcp_listener::TcpListener, label: &'static str) -> (Stream, SocketAddr) {
        loop {
            match listener.accept().await {
                Ok(accepted) => return accepted,
                Err(error) => {
                    failed(&error, label);
                    delay::sleep_seconds(1.0).await
                }
            }
        }
    }
}

type Roots = (*const (), *const ());

fn roots<F: Future>(_: &F) -> Roots {
    (F::poll as *const (), std::ptr::drop_in_place::<F> as *const ())
}

// These two synthetic callers retain the loop and delay as separate polls. The single #115
// caller at 0x2cde180 contains nine call sites for the three listeners.
pub mod connections {
    use super::*;

    pub async fn first(listener: &tcp_listener::TcpListener, label: &'static str) {
        loop {
            black_box(node_port::accept(listener, label).await);
        }
    }

    pub async fn second(listener: &tcp_listener::TcpListener, label: &'static str) -> usize {
        let mut count = 0;
        loop {
            black_box(node_port::accept(listener, label).await);
            count += 1;
            if count > 9 {
                return count;
            }
        }
    }

    #[inline(never)]
    pub fn all(listener: &tcp_listener::TcpListener, label: &'static str) -> [Roots; 3] {
        [roots(&first(listener, label)), roots(&second(listener, label)), roots(&delay::sleep_seconds(2.0))]
    }
}

fn main() {
    black_box(anyhow::Error::msg::<&'static str> as fn(&'static str) -> anyhow::Error);
    black_box(connections::all as *const ());
}
