//! Accept loop of a node port: node #115 0x2afae20. Only compiled; no socket is opened.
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

    // The flag is stored in the future across the suspension (+0xca to +0xc8) and never read
    // again. What its user did is not visible, so it is empty here.
    fn failed(_: &anyhow::Error, _: bool) {}

    pub async fn accept(listener: &tcp_listener::TcpListener, flag: bool) -> (Stream, SocketAddr) {
        loop {
            match listener.accept().await {
                Ok(accepted) => return accepted,
                Err(error) => {
                    failed(&error, flag);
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

// The node has two callers of the loop in one module, which also delays elsewhere. Both facts keep
// the polls of the loop and of the delay out of line.
pub mod connections {
    use super::*;

    pub async fn first(listener: &tcp_listener::TcpListener, flag: bool) {
        loop {
            black_box(node_port::accept(listener, flag).await);
        }
    }

    pub async fn second(listener: &tcp_listener::TcpListener, flag: bool) -> usize {
        let mut count = 0;
        loop {
            black_box(node_port::accept(listener, flag).await);
            count += 1;
            if count > 9 {
                return count;
            }
        }
    }

    #[inline(never)]
    pub fn all(listener: &tcp_listener::TcpListener, flag: bool) -> [Roots; 3] {
        [roots(&first(listener, flag)), roots(&second(listener, flag)), roots(&delay::sleep_seconds(2.0))]
    }
}

fn main() {
    black_box(connections::all as *const ());
}
