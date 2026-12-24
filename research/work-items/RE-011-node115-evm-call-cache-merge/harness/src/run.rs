//! MIT. Executable check only: merge small and large maps, print the rows and count live bytes.
use crate::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering::Relaxed};

static LIVE: AtomicIsize = AtomicIsize::new(0);
struct Counting;
// SAFETY: forwards to the system allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LIVE.fetch_add(layout.size() as isize, Relaxed);
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as isize, Relaxed);
        System.dealloc(at, layout)
    }
}
#[global_allocator]
static GLOBAL: Counting = Counting;

/// Rows `from, from + 2, ...`. Even multiples of 4 own their output bytes.
fn map(large: bool, from: u8, rows: u8, gas: u64) -> L1Map<Input, Outcome> {
    let mut out = if large { L1Map::Large(BTreeMap::new()) } else { L1Map::Small(VecDeque::new()) };
    for i in (0..rows).rev() {
        let n = from + 2 * i;
        let value = if n % 4 == 0 { Outcome::Ok { gas_used: gas, bytes: Bytes::from(vec![n; 9]) } } else { Outcome::Error };
        out.insert(Input(Bytes::from(vec![n; 5]), 7), value);
    }
    out
}

pub fn check() {
    println!("rows"); // allocates the output buffer before anything is counted
    for (a, b) in [(false, false), (false, true), (true, false), (true, true)] {
        for (n, m, from) in [(0, 0, 0), (3, 0, 0), (0, 3, 0), (4, 4, 0), (4, 4, 1), (30, 25, 20)] {
            let before = LIVE.load(Relaxed);
            let (mut old, new) = (map(a, 0, n, 1), map(b, from, m, 2));
            black_box(merge as fn(&mut _, _))(&mut old, new);
            let mut text = String::with_capacity(1024);
            for (key, value) in old {
                let gas = match value {
                    Outcome::Ok { gas_used, bytes } => gas_used * u64::from(bytes[8] == key.0[4]),
                    _ => 9,
                };
                text += &format!("{}:{gas} ", key.0[0]);
            }
            println!("{a} {b} {n} {m} {from} | {text}");
            drop(text);
            println!("live {}", LIVE.load(Relaxed) - before);
        }
    }
}
