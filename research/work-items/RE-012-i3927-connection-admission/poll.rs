// RE-012 #3927. Offline layout and code generation probe only.
// The two const labels distinguish Arc drop targets and child dispatch flags.
// Opaque channel tails model the scalar and paired loads in the two clones.
use parking_lot::Mutex;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use transport::{Book, Limit, Log, Ref, Stream, Writer};

#[derive(Clone, Copy)]
pub enum Mode {
    A,
    B,
    C,
    D,
}
#[derive(Clone)]
pub struct Full(Ref<1>, Limit, Ref<3>, Mode);
#[derive(Clone)]
#[repr(C)]
pub struct Channel<const K: usize>(
    tokio::sync::mpsc::UnboundedSender<[u64; K]>,
    Ref<2>,
    u64,
    f64,
    f64,
);
#[derive(Clone)]
#[repr(u8)]
pub enum Auth {
    Active([u8; 20], Ref<1>, Ref<3>, Channel<8>, Channel<9>),
    Idle,
}
pub struct Context {
    peers: Ref<7>,
    log: Log,
    a: Ref<4>,
    b: Ref<2>,
    w: bool,
}
impl Context {
    fn writer(&self) -> Log {
        self.log.clone()
    }
}
#[derive(Clone)]
pub struct Config<const ID: usize> {
    book: Book,
    peer: Ref<ID>,
    policy: Option<Full>,
    log: Log,
    auth: Auth,
}
#[inline(never)]
// Model the writer call ABI and the possibility of unwinding through the lock.
fn record(log: &mut Writer, pair: (&str, Ipv4Addr)) -> [u64; 3] {
    assert!(black_box((log, pair)).1.0.len() > 0);
    [0; 3]
}
fn key(x: u64) -> u64 {
    x.wrapping_add(1)
}

#[inline(always)]
// Model the child storage and state transitions only. The payload is opaque.
fn child<const ID: usize>(
    config: Config<ID>,
    stream: Stream,
    log: Log,
    peers: Ref<7>,
    ip: Ipv4Addr,
    flag: bool,
) -> impl Future<Output = ()> {
    async move {
        black_box((&config, &stream, &log, &peers, ip, flag));
        std::future::pending::<()>().await;
        let scratch = black_box([0u64; 1490]);
        std::future::pending::<()>().await;
        black_box((scratch, config, stream, log, peers, ip, flag));
    }
}

pub fn serve<const ID: usize>(
    ctx: Context,
    listener: tcp_listener::TcpListener,
    auth: Auth,
    writer: Log,
    pair: Option<(Ref<1>, Ref<3>)>,
    peer: Ref<ID>,
    mode: Mode,
    flag: bool,
) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move {
        let config = Config {
            book: Arc::new(Mutex::new(0)),
            peer,
            policy: pair.map(|(first, b)| {
                let a = first;
                let mut limit = transport::counter(600, "abci_stream".to_owned());
                limit.f = key;
                let limit = Arc::new(Mutex::new(limit));
                Full(a, limit, b, mode)
            }),
            log: writer,
            auth: auth.clone(),
        };
        loop {
            let (stream, address) = node_port::accept(&listener, flag).await;
            let config = config.clone();
            let IpAddr::V4(ip) = address.ip() else {
                continue;
            };
            let log = ctx.writer();
            record(&mut log.lock(), ("handle_stream_connection", ip));
            let peers = ctx.peers.clone();
            tokio::spawn(child(config, stream, log, peers, ip, ID == 6));
        }
    })
}
fn main() {
    black_box((
        serve::<5> as *const (),
        serve::<6> as *const (),
        transport::release as *const (),
    ));
}
