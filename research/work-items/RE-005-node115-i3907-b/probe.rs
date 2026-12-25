// Only the newly compiled standard library and this probe run.
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::panic::{catch_unwind, resume_unwind};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

struct Trace;
#[global_allocator]
static ALLOC: Trace = Trace;
static STEP: AtomicUsize = AtomicUsize::new(0);
static USED: AtomicUsize = AtomicUsize::new(0);
static EVENTS: [AtomicUsize; 4096] = [const { AtomicUsize::new(0) }; 4096];

// Single-threaded. Never allocate, panic or format in the hook.
unsafe impl GlobalAlloc for Trace {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let step = STEP.load(Relaxed);
        if step != 0 {
            if let Some(slot) = EVENTS.get(USED.fetch_add(1, Relaxed)) {
                slot.store((step << 32) | l.size(), Relaxed);
            }
        }
        System.dealloc(p, l);
    }
}

#[inline(never)]
fn paired<const K: usize>(
    first: BTreeMap<[u8; K], [u64; 9]>,
    second: impl FnOnce() -> Result<(), ()>,
) -> Result<BTreeMap<[u8; K], [u64; 9]>, ()> {
    second()?;
    Ok(first)
}

fn run<const K: usize>(n: usize, mode: &str) {
    type Value = [u64; 9];
    assert_eq!(size_of::<([u8; K], Value)>(), 96);
    let rows: Vec<_> = (0..n)
        .map(|i| {
            let mut key = [0; K];
            key[..8].copy_from_slice(&i.to_be_bytes());
            (key, [i as u64; 9])
        })
        .collect();
    let map: BTreeMap<_, _> = rows.into_iter().collect();
    let payload = Box::new(1u32);
    USED.store(0, Relaxed);
    let result = catch_unwind(move || {
        STEP.store(1, Relaxed);
        match mode {
            "walk" => {
                let mut it = map.into_iter();
                for i in 0..=n {
                    STEP.store(i + 1, Relaxed);
                    assert_eq!(it.next().map(|(_, v)| v[0] as usize), (i < n).then_some(i));
                }
                drop(it);
            }
            "error" => assert!(paired(map, || std::hint::black_box(Err(()))).is_err()),
            _ => {
                let _ = paired(map, || resume_unwind(payload));
            }
        }
        STEP.store(0, Relaxed);
    });
    STEP.store(0, Relaxed);
    assert_eq!(result.is_err(), mode == "unwind");
    print!("{K} {n} {mode}");
    for e in &EVENTS[..USED.load(Relaxed)] {
        let x = e.load(Relaxed);
        print!(" {}:{}", x >> 32, x as u32);
    }
    println!();
}

fn main() {
    for n in [143, 1727, 20735] {
        for mode in ["walk", "error", "unwind"] {
            run::<20>(n, mode);
        }
    }
    run::<24>(143, "walk");
}
