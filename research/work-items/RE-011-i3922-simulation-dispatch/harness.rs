#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Two suspension points of the RPC simulation adapter. Only drops are measured.
use std::{
    future::Future,
    hint::black_box,
    pin::Pin,
    task::{Context, Poll},
};
// Opaque cleanup bodies stay local and out of line, as in the fee cancellation packet.
// They can unwind. No comparison credit for their contents.
macro_rules! opaque {
    () => {{ let mut a = [0u64; 8]; opaque!(@ a 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40); }};
    (@ $a:ident $($n:literal)*) => { $(
        $a[$n % 8] = black_box($a[($n * 3) % 8] ^ $n);
        if black_box($a[$n % 8] == $n) { black_box(&mut $a); }
    )* };
}
struct Acquire<T = u64>([T; 12]);
const WAIT_WORDS: usize = if cfg!(short_wait) { 24 } else { 25 };
struct Waiting<T = u64>([T; WAIT_WORDS]);
// CALL distinguishes two input owners with the same size and alignment.
// The Option supplies a layout niche. The field types are unknown.
struct Inputs<const CALL: bool>(Option<u128>, [u128; 32]);
struct Job<const CALL: bool>(Inputs<CALL>, [u128; 5]);
macro_rules! clean {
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
clean!(Acquire);
clean!(Waiting);

impl<const CALL: bool> Drop for Inputs<CALL> {
    fn drop(&mut self) {
        opaque!();
        if black_box(false) {
            panic!()
        }
        black_box((self, CALL));
    }
}
impl<const CALL: bool> Drop for Job<CALL> {
    fn drop(&mut self) {
        opaque!();
        if black_box(false) {
            panic!()
        }
        black_box((self, CALL));
    }
}

macro_rules! pending {
    ($t:ident) => {
        impl Future for $t {
            type Output = ();
            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                black_box((self, cx));
                black_box(Poll::Pending)
            }
        }
    };
}
pending!(Waiting);
impl<const CALL: bool> Future for Job<CALL> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        black_box((self, cx));
        black_box(Poll::Pending)
    }
}

#[repr(C)]
struct Initial([u64; 6], Acquire, u64);
async fn reserve(init: Initial) {
    if black_box(false) {
        return;
    }
    let flag = black_box(false);
    black_box(init);
    Waiting([0; WAIT_WORDS]).await;
    black_box(flag);
}
#[repr(C)]
struct Config([u64; 2], Acquire);

async fn limited(config: Config) {
    reserve(Initial([0; 6], config.1, config.0[0])).await;
}
async fn permit(ctx: u64) {
    let flag = black_box(false);
    let saved = black_box(ctx);
    let token = Acquire([0; 12]);
    if black_box(false) {
        return;
    }
    limited(Config([ctx; 2], token)).await;
    black_box((flag, saved));
}
// The opaque branches model early exits and ownership transfers only.
// One exit can consume the inputs. The other path waits for a permit first.
// Declaring the job before the first await keeps both flags live.
async fn dispatch<const CALL: bool>(inputs: Inputs<CALL>, ctx: [u64; 4]) {
    if black_box(false) {
        if black_box(false) {
            drop(inputs);
        }
    } else {
        let job;
        if black_box(false) {
            return;
        }
        permit(ctx[0]).await;
        if black_box(false) {
            return;
        }
        job = Job(inputs, [0; 5]);
        if black_box(false) {
            return;
        }
        job.await;
    }
}
fn emit(f: impl Future<Output = ()> + 'static) {
    drop(black_box(Box::pin(f) as Pin<Box<dyn Future<Output = ()>>>))
}
pub fn entry() {
    emit(dispatch::<false>(Inputs(None, [0; 32]), [0; 4]));
    emit(dispatch::<true>(Inputs(None, [0; 32]), [0; 4]));
    emit(reserve(Initial([0; 6], Acquire([0; 12]), 0)));
    emit(limited(Config([0; 2], Acquire([0; 12]))));
}
