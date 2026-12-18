// MIT. Layout probe for cancellation. No network operation is executed.
use std::{hint::black_box, net::SocketAddr, ptr::drop_in_place, time::Duration};
use tokio::net::{TcpListener, TcpStream};
#[allow(dead_code)]
struct Accepted {
    stream: TcpStream,
    peer: SocketAddr,
    port: u16,
    context: [u64; 14],
}
const _: () = assert!(size_of::<anyhow::Result<Accepted>>() == 184);
async fn wait<D: Into<f64>>(t: D) {
    tokio::time::sleep(Duration::from_secs_f64(t.into())).await;
}
async fn seconds(t: f64) {
    match &t {
        0.0 => (),
        x => wait(*x).await,
    }
}
async fn one(s: &TcpListener) -> anyhow::Result<Accepted> {
    let (stream, peer) = s.accept().await?;
    Ok(Accepted {
        stream,
        peer,
        port: s.local_addr()?.port(),
        context: [0; 14],
    })
}
#[cfg(not(gossip))]
async fn connection(s: &TcpListener, flag: bool) -> Accepted {
    loop {
        let outcome = one(s).await;
        match outcome {
            Ok(v) => return v,
            Err(_e) => {
                black_box(flag);
                seconds(1.0).await
            }
        }
    }
}
async fn server(capture: (&TcpListener, u64, u64)) -> Accepted {
    loop {
        black_box(&capture);
        let outcome = one(capture.0).await;
        match outcome {
            Ok(v) => return v,
            Err(_e) => seconds(1.0).await,
        }
    }
}
fn retain<const BYTES: usize, F: Future>(_: F) {
    const { assert!(size_of::<F>() == BYTES) };
    black_box(drop_in_place::<F> as *const ());
    #[cfg(not(gossip))]
    {
        black_box(drop_in_place::<(F, F, F)> as *const ());
        black_box(drop_in_place::<[F; 3]> as *const ());
    }
}
pub fn roots(s: &TcpListener) {
    #[cfg(not(gossip))]
    retain::<416, _>(connection(s, true));
    retain::<448, _>(server((s, 0, 0)));
}
fn main() {
    black_box(roots as *const ());
}
