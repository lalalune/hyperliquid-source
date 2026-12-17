use node115_owned_db_open::{
    family::{FamilyDescriptor, PreparedFamilies},
    resources::RetainedOptions,
};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    io::{self, BufRead},
    panic,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
};

// Single-threaded probe. Reserve distinctive byte lengths for completed names.
struct Trace;
#[global_allocator]
static TRACE: Trace = Trace;
static ACTIVE: AtomicBool = AtomicBool::new(false);
static ORDER: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Trace {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if ACTIVE.load(Relaxed) && l.align() == 1 && (1001..=1009).contains(&l.size()) {
            ORDER.store(ORDER.load(Relaxed) * 10 + l.size() - 1000, Relaxed);
        }
        System.dealloc(p, l);
    }
}
fn empty() -> RetainedOptions<(), ()> {
    RetainedOptions {
        environment: None,
        primary_cache: None,
        block: None,
    }
}
fn main() {
    panic::set_hook(Box::new(|_| {}));
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (prefix, h) = line.split_once(' ').unwrap();
        let n: usize = prefix.parse().unwrap();
        let bytes = (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
            .collect();
        let name = String::from_utf8(bytes).unwrap();
        let descriptors = (0..n)
            .map(|i| "a".repeat(1000 + i))
            .chain([name.clone(), "z".repeat(1008), "default".into()])
            .map(|name| FamilyDescriptor {
                retained: empty(),
                native: 1usize,
                name,
            })
            .collect();
        let f = PreparedFamilies::prepare(&empty(), descriptors, || unreachable!());
        ORDER.store(0, Relaxed);
        ACTIVE.store(true, Relaxed);
        let out = panic::catch_unwind(|| f.c_names());
        ACTIVE.store(false, Relaxed);
        let order = ORDER.load(Relaxed);
        assert_eq!(f.descriptors[n].name, name);
        match out {
            Ok(v) => {
                assert_eq!(v.len(), n + 3);
                for (x, d) in v.iter().zip(&f.descriptors) {
                    assert_eq!(x.as_bytes(), d.name.as_bytes());
                    assert_ne!(x.as_ptr().cast::<u8>(), d.name.as_ptr());
                }
                print!("ok {order} ");
                for b in v[n].as_bytes_with_nul() {
                    print!("{b:02x}");
                }
                println!();
            }
            Err(e) => {
                let msg = e.downcast_ref::<String>().unwrap();
                let pos = msg
                    .split_once("NulError(")
                    .unwrap()
                    .1
                    .split_once(',')
                    .unwrap()
                    .0;
                println!("err {order} {pos}");
            }
        }
    }
}
