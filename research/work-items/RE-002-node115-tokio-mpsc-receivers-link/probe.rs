use std::hint::black_box;
use std::num::{NonZeroU32, NonZeroU64};
use tokio::sync::mpsc;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
struct Buffer<const N: usize>(Vec<u8>, [u64; N]);

#[repr(C)]
struct Positive<const N: usize>(NonZeroU32, [u64; N]);

#[repr(C)]
struct Timed(u64, std::time::Duration);

#[repr(C)]
struct Flag(bool, [u64; 5]);

#[repr(u64)]
#[allow(dead_code)]
enum Kind { A, B, C }

#[repr(C)]
struct Tagged([u64; 34], Kind, u64);

type Spare<T> = Option<Option<Option<Option<T>>>>;

#[inline(never)]
fn exercise<T>(value: T) {
    let (tx, mut rx) = mpsc::channel(black_box(64));
    let _ = black_box(tx.try_send(value));
    let _ = black_box(rx.try_recv());
    drop(black_box(tx));
}

fn main() {
    black_box(exercise::<u64> as fn(_));
    black_box(exercise::<f64> as fn(_));
    black_box(exercise::<Timed> as fn(_));
    black_box(exercise::<NonZeroU64> as fn(_));
    black_box(exercise::<[u64; 2]> as fn(_));
    black_box(exercise::<Positive<2>> as fn(_));
    black_box(exercise::<Positive<3>> as fn(_));
    black_box(exercise::<[u64; 5]> as fn(_));
    black_box(exercise::<Vec<u8>> as fn(_));
    black_box(exercise::<Buffer<8>> as fn(_));
    black_box(exercise::<Buffer<19>> as fn(_));
    black_box(exercise::<Spare<Buffer<5>>> as fn(_));
    black_box(exercise::<Spare<Spare<Buffer<44>>>> as fn(_));
    black_box(exercise::<Flag> as fn(_));
    black_box(exercise::<Tagged> as fn(_));
}
