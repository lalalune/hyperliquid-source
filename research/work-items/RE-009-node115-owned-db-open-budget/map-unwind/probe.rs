use db::{
    family::{FamilyDescriptor, PreparedFamilies},
    resources::RetainedOptions,
};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    panic::{catch_unwind, AssertUnwindSafe},
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
};

struct Trace;
static KEYS: AtomicUsize = AtomicUsize::new(0);
static HANDLES: AtomicUsize = AtomicUsize::new(0);
static OPTIONS: AtomicUsize = AtomicUsize::new(0);
static NAMES: AtomicUsize = AtomicUsize::new(0);
static ORDER: AtomicUsize = AtomicUsize::new(0);
const LEN: usize = 997;
unsafe impl GlobalAlloc for Trace {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = System.alloc(l);
        if !p.is_null() && l.size() == LEN {
            KEYS.fetch_add(1, SeqCst);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if l.size() == LEN {
            KEYS.fetch_sub(1, SeqCst);
        }
        for (slot, id) in [(&HANDLES, 1), (&OPTIONS, 2), (&NAMES, 3)] {
            if slot.compare_exchange(p as usize, 0, SeqCst, SeqCst).is_ok() {
                ORDER.store(10 * ORDER.load(SeqCst) + id, SeqCst);
            }
        }
        System.dealloc(p, l)
    }
}
#[global_allocator]
static A: Trace = Trace;
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let mut failures = 0;
    for distinct in [1, 7, 70] {
        for prefix in 0..=64 {
            ORDER.store(0, SeqCst);
            let descriptors = (0..=prefix)
                .map(|i| {
                    let mut name = String::with_capacity(LEN + 20);
                    name.extend(std::iter::repeat_n((33 + i % distinct) as u8 as char, LEN));
                    FamilyDescriptor {
                        native: i + 1,
                        name,
                        retained: RetainedOptions::<(), ()> {
                            environment: None,
                            primary_cache: None,
                            block: None,
                        },
                    }
                })
                .collect();
            let db = PreparedFamilies {
                retained: vec![],
                descriptors,
            };
            let mut events = Vec::with_capacity(prefix + 1);
            let r = catch_unwind(AssertUnwindSafe(|| {
                let _ = db.open_database(
                    b"path",
                    || unreachable!(),
                    |_, n, o, h| {
                        assert_eq!(KEYS.load(SeqCst), 0);
                        HANDLES.store(h.as_ptr() as usize, SeqCst);
                        OPTIONS.store(o.as_ptr() as usize, SeqCst);
                        NAMES.store(n.as_ptr() as usize, SeqCst);
                        h.fill(1);
                        h[prefix] = usize::MAX;
                        Ok::<_, ()>(1)
                    },
                    |id| events.push((id, KEYS.load(SeqCst), ORDER.load(SeqCst))),
                );
            }));
            assert!(r.is_err());
            assert_eq!(KEYS.load(SeqCst), 0);
            assert_eq!(events.len(), prefix + 1);
            for (i, &(id, _, order)) in events.iter().enumerate() {
                assert_eq!((id, order), (i + 1, 123));
            }
            if events.iter().any(|e| e.1 != prefix.min(distinct)) {
                failures += 1;
            }
            if [0, 1, 12, 64].contains(&prefix) {
                println!(
                    "distinct {distinct} prefix {prefix} first {:?} last {:?}",
                    events[0], events[prefix]
                );
            }
        }
    }
    println!("cases 195 mismatches {failures}");
}
