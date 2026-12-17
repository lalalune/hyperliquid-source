// RE-010 #3914 node #115 l1-shared generate_ladder 0x38bddf0 probe. Independently authored, MIT.
// price_tick stands in for 0x3be2a50 (out of scope): only its signature and NonZeroU64 return matter.
// Jemalloc mirrors the node sized jemalloc release entry point; jem provides link-time stand-ins.
use std::num::{NonZeroU64, NonZeroUsize};
use std::hint::black_box;
use std::alloc::{GlobalAlloc, Layout};

unsafe extern "C" {
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 { unsafe { _rjem_mallocx(layout.size(), 0) } }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) { unsafe { _rjem_sdallocx(ptr, layout.size(), 0) } }
}
#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

pub struct Ladder { pub levels: Vec<(Option<u64>, u64)>, pub extra: u64 }

#[inline(never)]
pub fn price_tick(a: u64, b: u64, px: u64) -> NonZeroU64 {
    let v = black_box(a ^ b ^ px);
    if v == 7 { panic!("x") }
    NonZeroU64::new(v | 1).unwrap()
}

#[inline(never)]
pub fn generate_ladder(b: u64, start: u64, extra: u64, n: NonZeroUsize, a: u64) -> Ladder {
    let tick = price_tick(a, b, start).get();
    let mut px = (start / tick).saturating_mul(tick).max(1);
    let mut levels = Vec::new();
    for _ in 0..n.get() {
        levels.push((None, px));
        let next = (px as f64 * 1.003).round().max(0.0);
        let next = if !next.is_finite() { 0.0 } else if next > u64::MAX as f64 { u64::MAX as f64 } else { next };
        let next = (next as u64).max(1);
        let tick = price_tick(a, b, next).get();
        px = (next / tick).saturating_mul(tick).max(1);
    }
    Ladder { levels, extra }
}

fn main() {
    let l = generate_ladder(black_box(1), black_box(2), black_box(3), black_box(NonZeroUsize::new(4).unwrap()), black_box(5));
    let mut v: Vec<(Option<u64>, u64)> = black_box(Vec::new());
    jem::touch(&mut v, 2);
    println!("{} {} {}", l.levels.len(), l.extra, v.len());
}
