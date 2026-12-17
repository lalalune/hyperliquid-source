use settlement::{settle_compact, Fault, Position, Timestamp};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};
struct Trace;
static ALLOC: AtomicUsize = AtomicUsize::new(0);
static FREE: AtomicUsize = AtomicUsize::new(0);
#[global_allocator]
static TRACE: Trace = Trace;
// Single-threaded probe. Forward the original pointer and layout without
// allocating inside the hooks. Only read deltas across settle_compact.
unsafe impl GlobalAlloc for Trace {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOC.fetch_add(l.size(), Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        FREE.fetch_add(l.size(), Relaxed);
        unsafe { System.dealloc(p, l) }
    }
}
fn main() {
    for n in 0..5 {
        for bounds in [false, true] {
            for timed in [false, true] {
                let mut rows = (0..=n)
                    .map(|i| {
                        (
                            i,
                            Position {
                                size: 1,
                                margin_mode: 0,
                                isolated_balance: 0,
                                funding_accumulators: [0; 3],
                            },
                        )
                    })
                    .collect();
                let rates = (0..=n).map(|i| (i, 0.5)).collect();
                let mut prices = vec![10; n as usize];
                if !bounds {
                    prices.push(1 << 63);
                }
                let mut cross = 90;
                let time = timed.then_some(Timestamp {
                    date_word: 0xfd0016.try_into().unwrap(),
                    seconds: 59,
                    nanos: 501,
                });
                let start = ALLOC.load(Relaxed);
                let released = FREE.load(Relaxed);
                let cause = settle_compact(&mut rows, &rates, &prices, &mut cross, [1; 20], time)
                    .unwrap_err();
                let allocated = ALLOC.load(Relaxed) - start;
                let freed = FREE.load(Relaxed) - released;
                assert_eq!(
                    cause,
                    if bounds {
                        Fault::OracleIndex { asset: n }
                    } else {
                        Fault::NotionalRange { asset: n }
                    }
                );
                println!("{n} {} {} {allocated} {freed}", bounds as u8, timed as u8);
            }
        }
    }
}
