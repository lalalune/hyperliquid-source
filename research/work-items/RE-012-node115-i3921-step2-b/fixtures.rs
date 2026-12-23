// MIT. Single-threaded exercise of the same Snapshot futures with System.
// The observer never allocates. Only size/alignment events leave the process.
use mylib::{AbciStateInfoHandler, FileQuery, InnerState, Snapshot};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::task::{Context, Poll, Waker};

struct Observer;
static ACTIVE: AtomicBool = AtomicBool::new(false);
static EVENTS: AtomicU64 = AtomicU64::new(0);

#[global_allocator]
static OBSERVER: Observer = Observer;

// SAFETY: All pointers and layouts are passed unchanged to System. The
// bookkeeping uses only atomics and wrapping integer operations.
unsafe impl GlobalAlloc for Observer {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        if ACTIVE.load(Relaxed) {
            let event = ((layout.size() as u64) << 4) | (layout.align() as u64);
            EVENTS.store(EVENTS.load(Relaxed).wrapping_shl(12) | event, Relaxed);
        }
        unsafe { System.dealloc(p, layout) }
    }
}

fn main() {
    let handler = AbciStateInfoHandler {
        inner: Box::default(),
    };
    assert_eq!(std::mem::size_of::<Snapshot>(), 64);
    assert_eq!(std::mem::offset_of!(Snapshot, out_path), 0);
    assert_eq!(std::mem::offset_of!(Snapshot, request), 24);
    assert_eq!(std::mem::offset_of!(Snapshot, include_height), 56);
    assert_eq!(std::mem::offset_of!(InnerState, lock), 320);
    let mut cx = Context::from_waker(Waker::noop());
    for variant in ["ref", "none", "empty", "coin"] {
        for path in [0, 1, 100] {
            for stage in ["outer", "inner", "ready"] {
                let request = match variant {
                    "ref" => FileQuery::ReferrerStates,
                    _ => FileQuery::L4Snapshots {
                        include_users: true,
                        include_trigger_orders: false,
                        coin: match variant {
                            "coin" => Some("x".repeat(19)),
                            "empty" => Some(String::new()),
                            _ => None,
                        },
                        include_l4_details: true,
                    },
                };
                let arg = Snapshot {
                    request,
                    out_path: "y".repeat(path),
                    include_height: true,
                };
                let mut f = handler.fixture(arg, stage == "inner");
                let frame = std::mem::size_of_val(&*f);
                EVENTS.store(0, Relaxed);
                ACTIVE.store(true, Relaxed);
                if stage == "ready" {
                    assert!(matches!(f.as_mut().poll(&mut cx), Poll::Ready(_)));
                }
                drop(f);
                ACTIVE.store(false, Relaxed);
                println!(
                    "{variant} {path} {stage} {frame} {:x}",
                    EVENTS.load(Relaxed)
                );
            }
        }
    }
}
