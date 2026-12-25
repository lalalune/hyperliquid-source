//! Start of one worker per accepted peer connection. Types stand for the node's: only size, niches and drops matter.
//! `conn` and `conn_one` build this file with different codegen unit counts. MIT.
use std::fmt;
use std::future::Future;
use std::hint::black_box;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

#[derive(Clone, Copy)]
pub enum NodeKind {
    Validator,
    Gossip,
}

/// Which end opened the connection.
#[derive(Clone, Copy)]
pub enum Side {
    In,
    Out,
    Both,
}

impl fmt::Display for NodeKind {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NodeKind::Gossip => f.pad("gossip"),
            NodeKind::Validator => f.pad("validator"),
        }
    }
}

/// Stands for shared state whose release can panic.
#[derive(Default)]
pub struct Load<const N: usize>(pub Vec<[u64; N]>);

impl<const N: usize> Drop for Load<N> {
    fn drop(&mut self) {
        assert!(black_box(self.0.len()) != N);
    }
}

pub type Shared<const N: usize> = Arc<Mutex<Load<N>>>;

/// What every connection worker shares.
pub struct Listener {
    pub a: Shared<1>,
    pub b: Shared<2>,
    pub c: Shared<3>,
    pub d: Shared<4>,
    pub peer: u32,
    pub low: bool,
}

/// A connected stream and its peer.
pub struct Stream {
    pub io: Io,
    pub peer: u64,
}

pub enum Handle {
    One(Shared<5>),
    Many(Shared<6>),
}

pub struct Io {
    pub handle: Handle,
    pub c: Shared<7>,
    pub fd: u64,
}

pub enum Request {
    Live { flags: [u32; 5], a: Shared<8>, b: Shared<9>, c: [Shared<10>; 2], d: [u64; 3], e: Shared<11>, f: [u64; 4] },
    Dead,
}

pub type Pair = Option<(Shared<12>, Shared<13>)>;

impl Drop for Io {
    fn drop(&mut self) {
        // The real registration is taken off its driver here, which can panic.
        assert!(black_box(self.fd) != 9);
    }
}

/// Stands for one network step.
pub struct Step<const W: usize>(pub [u64; W], pub Shared<14>);

impl<const W: usize> Future for Step<W> {
    type Output = u64;
    #[inline(never)]
    fn poll(self: Pin<&mut Self>, _: &mut Context) -> Poll<u64> {
        black_box(Poll::Ready(self.0[0]))
    }
}

pub fn step<const W: usize>(v: &u64) -> Step<W> {
    Step([black_box(*v); W], black_box(Shared::default()))
}

impl Listener {
    /// Launches the worker of one accepted connection.
    fn listen<T: Send + Sync + 'static>(&self, stream: Stream, mode: Side, state: Arc<T>, pair: Pair, request: Request, kind: NodeKind) {
        let context = Listener { a: self.a.clone(), b: self.b.clone(), c: self.c.clone(), d: self.d.clone(), ..*self };
        let log = self.b.clone();
        let name = format!("{kind} connection listener");
        base::lu::spawn(&name, async move {
            let (state, pair, mode, log, request) = (&state, &pair, mode, &log, &request);
            let v = step::<69>(&stream.peer).await;
            black_box((state, pair, mode, log, request, &stream, &kind, &context, v));
        });
    }

    #[inline(never)]
    pub fn listen_validator(&self, stream: Stream, mode: Side, state: Shared<21>, pair: Pair, request: Request) {
        self.listen(stream, mode, state, pair, request, NodeKind::Validator)
    }

    #[inline(never)]
    pub fn listen_gossip(&self, stream: Stream, mode: Side, state: Shared<20>, pair: Pair, request: Request) {
        self.listen(stream, mode, state, pair, request, NodeKind::Gossip)
    }
}
