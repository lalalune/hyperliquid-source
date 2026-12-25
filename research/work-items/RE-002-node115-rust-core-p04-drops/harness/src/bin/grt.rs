//! Drop glue of the greeting-read future polled inside the node/src/connections.rs:224 stream handlers (node #115
//! 0x2aa1c40; its glue is called from the handler glues 0x2aa1640 / 0x2aa3920, the measure-timeout glue 0x2aa7210 and
//! the handler polls 0x2accee0 / 0x2ad0db0). Built on the repository's net-utils crate (async-tcp): Stream and
//! read_greeting are that crate's reconstruction; the second awaited operation is a stand-in. Never polled.
//!
//! Observed in node #115: state byte @0x14c (0, 3, 4). Unresumed drops the Stream parameter @0 (glue 0x2ab9750, tail
//! call); 16 Copy parameter bytes follow @0x98 and are not saved. States 3 and 4 hold the moved Stream @0xa8 and drop it
//! last, then clear one byte @0x150. State 3: a String @0x158 (the read description) and the read_bincode future
//! @0x1e8 (state @0x3e9; its read_bytes state @0x1e8: 3 = header deadline @0x1f0 (glue 0x2aaa0e0), 5 = payload deadline
//! @0x228 (glue 0x2aa8ca0) and the body Vec @0x200, flag @0x1e9). State 4: the next awaited operation @0x160 (glue
//! 0x2ac07c0, an operation whose drop can unwind). The 12 bytes @0x140 are an Ipv4Addr and a u16 with their saved copies.
//! Source shape that gives this layout (rustc 1.95): the description is scoped in a block with the read and its match,
//! so it has no drop flag and the Result temporary is not live across the second await; the two 8-byte parameters are
//! consumed by value (a borrow by format! would save copies); three saved bytes precede the one-byte flag; an 8-byte
//! local live across the second await places the operation at @0x160.
#![allow(dead_code)]
use net_utils::tcp::asynchronous::Stream;
use std::hint::black_box;
use std::net::Ipv4Addr;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Stand-in for the operation awaited in state 4 (0xda0 bytes; its drop is one out-of-line call that may unwind).
pub struct Op(pub [u64; 436], pub net_utils::gossip::TcpGreeting, pub Ipv4Addr, pub u16);
impl Drop for Op {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(self.0[0] == 1) { panic!(); }
        black_box(&mut self.0);
    }
}
impl std::future::Future for Op {
    type Output = u64;
    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<u64> {
        if black_box(false) { std::task::Poll::Ready(0) } else { std::task::Poll::Pending }
    }
}

pub async fn greet(mut stream: Stream, ip: Ipv4Addr, port: u16, k: &'static u64, w: u64) -> u64 {
    let (f1, f2, f3) = black_box((true, false, true));
    let g = {
        let desc = format!("tcp greeting {ip}:{port} {}", black_box((k, w)).1);
        match stream.read_greeting(&desc).await {
            Ok(g) => g,
            Err(e) => {
                drop(e);
                return 0;
            }
        }
    };
    let t = black_box(0u64);
    let n = Op(black_box([0; 436]), g, ip, port).await;
    black_box(t);
    if n == 0 { drop(stream); }
    black_box((f1, f2, f3));
    n
}

// A second reader of the same stream type: the header and payload deadline futures get a second user, so their glue
// stays out of line as in #115 (0x2aaa0e0 and 0x2aa8ca0 have callers outside 0x2aa1c40).
pub async fn other(mut stream: Stream) -> u64 {
    let g = stream.read_bytes(true, "x", 9, |a| { black_box(a); }).await;
    black_box(&g);
    0
}
fn pin<T>() -> usize { black_box(std::ptr::drop_in_place::<T> as *const () as usize) }
fn glue<F, G: FnOnce(Stream, Ipv4Addr, u16, &'static u64, u64) -> F>(_: G) -> usize { pin::<F>() }
fn glue2<F, G: FnOnce(Stream) -> F>(_: G) -> usize { pin::<F>() }
#[inline(never)]
pub fn keep() -> usize { glue(greet) ^ glue2(other) }
fn main() { black_box(keep()); }
