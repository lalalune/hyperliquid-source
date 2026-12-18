#![allow(dead_code)]
//! MIT. Compile-only ownership model adapted from RE-011-i3922-estimate-cancellation.
//! The opaque calls model unwind boundaries. Only compiler drop glue is compared.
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
type Overrides = Option<HashMap<[u8; 20], Account, Seed>>;
struct Map(std::mem::ManuallyDrop<Overrides>);
impl Drop for Map {
    #[inline(always)]
    fn drop(&mut self) {
        // SAFETY: entry initializes the private field. Only Drop takes it,
        // exactly once, and ManuallyDrop suppresses implicit field cleanup.
        #[cfg(not(borrowed))]
        unsafe {
            drop(std::mem::ManuallyDrop::take(&mut self.0))
        }
        #[cfg(borrowed)]
        unsafe {
            std::mem::ManuallyDrop::drop(&mut self.0)
        }
    }
}
struct Tx<T = u128>(Option<T>, [T; 28]);
enum Block {
    Latest,
    Given([u64; 4]),
}
#[repr(C)]
struct Inputs(Tx, Map, Extra, Block);
#[repr(C)]
struct BlockOverrides(
    #[cfg(wide)] u64,
    [u64; 24],
    Option<std::collections::BTreeMap<u64, [u8; 32]>>,
    [u64; 11],
);
type Extra = Option<Box<BlockOverrides>>;
#[repr(C)]
struct Run<T = u128>(Inputs, [T; 66]);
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
    async fn call(&self, tx: Tx, block: Block, map: Map, extra: Extra) {
        if black_box(false) {
            return;
        }
        // Consume initial arguments before suspension. Child internals are opaque.
        black_box(self);
        Run(Inputs(tx, map, extra, block), [0; 66]).await;
    }
}
pub fn entry() {
    black_box(std::mem::drop::<Map> as fn(Map));
    black_box(std::mem::drop::<Inputs> as fn(Inputs));
    let fut = Server.call(
        black_box(Tx(None, [0; 28])),
        black_box(Block::Latest),
        black_box(Map(std::mem::ManuallyDrop::new(None))),
        black_box(None),
    );
    drop(black_box(Box::pin(fut) as Pin<Box<dyn Future<Output = ()>>>))
}

// Compile-only external allocator interface from RE-011-i3922-task-stages.
// Linking and running the harness are outside this experiment.
use std::alloc::{GlobalAlloc, Layout};
struct Boundary;
extern "C" {
    fn _rjem_je_sdallocx(p: *mut u8, size: usize, flags: i32);
    fn _rjem_je_mallocx(n: usize, flags: i32) -> *mut u8;
}
unsafe impl GlobalAlloc for Boundary {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        _rjem_je_mallocx(l.size(), l.align().trailing_zeros() as i32)
    }
    #[inline(always)]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let shift = if l.align() > 16 || l.align() > l.size() {
            l.align().trailing_zeros() as i32
        } else {
            0
        };
        _rjem_je_sdallocx(p, l.size(), shift)
    }
}
#[global_allocator]
static ALLOC: Boundary = Boundary;
fn main() {
    entry()
}
