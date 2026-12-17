#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Layout and ownership model for the outer gas-estimation future only.
use std::{
    future::Future,
    hint::black_box,
    pin::Pin,
    task::{Context, Poll},
};
macro_rules! opaque {
    () => {{ let mut a = [0u64; 8]; opaque!(@ a 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40); }};
    (@ $a:ident $($n:literal)*) => { $(
        $a[$n % 8] = black_box($a[($n * 3) % 8] ^ $n);
        if black_box($a[$n % 8] == $n) { black_box(&mut $a); }
    )* };
}
use std::collections::HashMap;
#[derive(Default)]
struct Seed(u64);
// Opaque ownership boundaries. The map stride includes the 20-byte key
// and four bytes of padding before the value.
#[cfg(not(smaller))]
const WORDS: usize = 24;
#[cfg(smaller)]
const WORDS: usize = 23;
struct Account<T = u64>([T; WORDS]);
type Map = Option<HashMap<[u8; 20], Account, Seed>>;
struct Tx<T = u128>(Option<T>, [T; 28]);
enum Block {
    Latest,
    Given([u64; 4]),
}
#[repr(C)]
struct Inputs(Tx, Map, Block);
#[repr(C)]
struct Run<T = u128>(Inputs, [T; 67]);
struct Server;
macro_rules! cleanup {
    ($t:ident) => {
        impl<T> Drop for $t<T> {
            fn drop(&mut self) {
                opaque!();
                if black_box(false) {
                    panic!()
                }
                black_box(self);
            }
        }
    };
}
cleanup!(Account);
cleanup!(Run);
cleanup!(Tx);
impl Future for Run {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        black_box((self, cx));
        black_box(Poll::Pending)
    }
}
impl Server {
    async fn estimate(&self, tx: Tx, block: Block, map: Map) {
        if black_box(false) {
            return;
        }
        // Consume initial arguments before suspension. Child internals are opaque.
        black_box(self);
        Run(Inputs(tx, map, block), [0; 67]).await;
    }
}
pub fn entry() {
    black_box(std::mem::drop::<Map> as fn(Map));
    black_box(std::mem::drop::<Inputs> as fn(Inputs));
    let fut = Server.estimate(
        black_box(Tx(None, [0; 28])),
        black_box(Block::Latest),
        black_box(None),
    );
    drop(black_box(Box::pin(fut) as Pin<Box<dyn Future<Output = ()>>>))
}
