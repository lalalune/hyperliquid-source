#![forbid(unsafe_code)]
use core::hint::black_box;
use hl_w21_ihb_lib_im_small_x::{ex_bulk, ex_get, P2, P2b, P4, H16, U2, WK};
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

macro_rules! bulk {
    ($n:expr; $($w:literal)*) => { $(
        ex_bulk::<WK<$w>, u64>($n);
        ex_bulk::<WK<$w>, (u64, u64)>($n);
    )* };
}

fn run_all(x: &[u8]) -> usize {
    let n = x.len();
    ex_get::<H16, u64>(n);
    ex_get::<u128, u64>(n);
    ex_get::<U2, u64>(n);
    ex_bulk::<H16, u64>(n);
    ex_bulk::<[u8; 16], u64>(n);
    ex_bulk::<u128, u64>(n);
    ex_bulk::<U2, u64>(n);
    ex_bulk::<P2, u64>(n);
    ex_bulk::<P4, u64>(n);
    ex_bulk::<P2b, u64>(n);
    ex_bulk::<(u64, u64), u64>(n);
    bulk!(n; 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24);
    black_box(n)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        return;
    }
    run_all(args[1].as_bytes());
}
