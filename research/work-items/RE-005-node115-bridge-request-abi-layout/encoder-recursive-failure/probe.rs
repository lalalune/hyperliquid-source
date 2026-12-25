use node115_bridge_request_abi::normalization::Token;
use std::io::stdin;

fn parse(it: &mut impl Iterator<Item = u64>) -> Token {
    let tag = it.next().unwrap() as u8;
    let byte_len = it.next().unwrap();
    let children = (0..it.next().unwrap()).map(|_| parse(it)).collect();
    Token {
        tag,
        byte_len,
        children,
    }
}
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

struct Monitor;
#[global_allocator]
static MONITOR: Monitor = Monitor;
static ACTIVE: AtomicBool = AtomicBool::new(false);
static N: AtomicUsize = AtomicUsize::new(0);
static PTR: [AtomicUsize; 128] = [const { AtomicUsize::new(0) }; 128];
static SIZE: [AtomicUsize; 128] = [const { AtomicUsize::new(0) }; 128];

// SAFETY: forward every allocation unchanged to System with the original
// layout. The single-threaded probe records only integers without allocating.
unsafe impl GlobalAlloc for Monitor {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc(layout);
        record(ptr, layout.size(), false);
        ptr
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record(ptr, layout.size(), true);
        System.dealloc(ptr, layout)
    }
}

fn record(ptr: *mut u8, size: usize, free: bool) {
    if ACTIVE.load(SeqCst) {
        let i = N.fetch_add(1, SeqCst);
        if i < PTR.len() {
            PTR[i].store(ptr as usize, SeqCst);
            SIZE[i].store(size | free as usize, SeqCst);
        }
    }
}
fn main() {
    for line in stdin().lines() {
        let line = line.unwrap();
        let mut it = line.split_whitespace().map(|s| s.parse().unwrap());
        let token = parse(&mut it);
        assert!(it.next().is_none());
        N.store(0, SeqCst);
        ACTIVE.store(true, SeqCst);
        let err = token.layout().unwrap_err();
        ACTIVE.store(false, SeqCst);
        let mut ids = vec![];
        print!("{err:?}");
        for i in 0..N.load(SeqCst) {
            let p = PTR[i].load(SeqCst);
            let n = SIZE[i].load(SeqCst);
            if n & 1 == 0 {
                ids.push(p);
            }
            let id = ids.iter().position(|&x| x == p).unwrap();
            print!(" {}{id}/{}", if n & 1 == 0 { "+" } else { "-" }, n & !1);
        }
        println!();
    }
}
