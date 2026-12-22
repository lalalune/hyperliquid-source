// MIT. Observe real String and Vec drops in a single-threaded offline model.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

struct Monitor;
#[global_allocator]
static ALLOC: Monitor = Monitor;
static PHASE: AtomicUsize = AtomicUsize::new(0);
static COUNT: AtomicUsize = AtomicUsize::new(0);
static EVENTS: [AtomicUsize; 32] = [const { AtomicUsize::new(0) }; 32];

unsafe impl GlobalAlloc for Monitor {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let phase = PHASE.load(SeqCst);
        if phase != 0 {
            // Never allocate or panic inside the allocator.
            let i = COUNT.fetch_add(1, SeqCst);
            if let Some(event) = EVENTS.get(i) {
                event.store(phase * 10000 + layout.size(), SeqCst);
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[inline(never)]
fn archive(mode: &str, heights: &[u64]) -> Result<Vec<String>, usize> {
    match mode {
        "directory" => return Err(1),
        "scan" => return Err(2),
        "exists" => return Ok(Vec::new()),
        _ if heights.is_empty() => return Ok(Vec::new()),
        _ => {}
    }
    let names: Vec<String> = heights.iter().map(|x| x.to_string()).collect();
    match mode {
        "quote" => Err(3),
        "runner" => Err(4),
        "done" => Ok(names),
        _ => unreachable!(),
    }
}

fn main() {
    for mode in ["directory", "scan", "exists", "empty", "quote", "runner", "done"] {
        let sample = [0, 10, u64::MAX, 999];
        let heights = if mode == "empty" { &sample[..0] } else { &sample[..] };
        COUNT.store(0, SeqCst);
        PHASE.store(1, SeqCst);
        let result = archive(mode, heights);
        PHASE.store(2, SeqCst);
        let (error, cap, len) = match &result {
            Ok(v) => (0, v.capacity(), v.len()),
            Err(e) => (*e, 0, 0),
        };
        drop(result);
        PHASE.store(0, SeqCst);
        print!("{mode} {error} {cap} {len}");
        for event in &EVENTS[..COUNT.load(SeqCst)] {
            let n = event.load(SeqCst);
            print!(" {}:{}", n / 10000, n % 10000);
        }
        println!();
    }
}
