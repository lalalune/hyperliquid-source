use node115_slice20_equal::{tag95_native::Items, tag95_payload::Payload};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

struct Observer;
static ACTIVE: AtomicBool = AtomicBool::new(false);
static COUNT: AtomicUsize = AtomicUsize::new(0);
static BASE: [AtomicUsize; 128] = [const { AtomicUsize::new(0) }; 128];
static SIZE: [AtomicUsize; 128] = [const { AtomicUsize::new(0) }; 128];

// Forward unchanged to System. Never allocate, unwind or read freed storage here.
unsafe impl GlobalAlloc for Observer {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        if ACTIVE.load(SeqCst) {
            let i = COUNT.fetch_add(1, SeqCst);
            if let (Some(base), Some(size)) = (BASE.get(i), SIZE.get(i)) {
                base.store(p.addr(), SeqCst);
                size.store(layout.size(), SeqCst);
            }
        }
        unsafe { System.dealloc(p, layout) }
    }
}
#[global_allocator]
static GLOBAL: Observer = Observer;

fn row(i: usize) -> ([u8; 20], u64) {
    let mut key = [0; 20];
    key[..4].copy_from_slice(&(i as u32).to_be_bytes());
    (key, i as u64 + 91)
}
fn check(n: usize, kind: usize, change: usize) {
    let mut left: VecDeque<_> = (0..n).map(row).collect();
    if change < n {
        left[change].1 ^= 1;
    } else if change > n {
        left.push_back(row(n));
    }
    let left = Payload::Collection(Items::Queue(left));
    let mut keys = Vec::new();
    let mut queue = 0;
    let right = if kind == 1 {
        let mut t = BTreeMap::new();
        for (k, v) in (0..n).map(row) {
            t.insert(k, v);
        }
        for (k, v) in &t {
            keys.push((std::ptr::from_ref(k).addr(), std::ptr::from_ref(v).addr()));
        }
        Items::Tree(t)
    } else {
        let head = if kind == 2 { n / 2 } else { 0 };
        let mut q = VecDeque::with_capacity(n);
        for i in (n - head..n).chain(0..n - head) {
            q.push_back(row(i));
        }
        for _ in 0..head {
            let item = q.pop_front().unwrap();
            q.push_back(item);
        }
        assert_eq!(q.capacity(), n);
        let (a, b) = q.as_slices();
        assert_eq!(b.len(), head);
        queue = if b.is_empty() { a } else { b }.as_ptr().addr();
        Items::Queue(q)
    };
    COUNT.store(0, SeqCst);
    ACTIVE.store(true, SeqCst);
    let keep = left.retain_match(Payload::Collection(right));
    let now = COUNT.load(SeqCst);
    let ok = keep.is_some();
    drop(keep);
    ACTIVE.store(false, SeqCst);
    let count = COUNT.load(SeqCst);
    assert!(count <= BASE.len());
    print!("{n} {kind} {change} {} {now}", u8::from(ok));
    let mut covered = 0;
    for i in 0..count {
        let base = BASE[i].load(SeqCst);
        let size = SIZE[i].load(SeqCst);
        if kind == 1 {
            let mut members = keys
                .iter()
                .enumerate()
                .filter(|(_, (k, _))| (base..base + size).contains(k));
            let first = members.clone().next().unwrap().0;
            for (j, (_, &(key, value))) in members.by_ref().enumerate() {
                assert_eq!((key, value), (base + 96 + j * 20, base + 8 + j * 8));
                covered += 1;
            }
            print!(" {first} {size}");
        } else {
            assert_eq!(base, queue);
            print!(" 0 {size}");
        }
    }
    assert_eq!(covered, keys.len());
    println!();
}
fn main() {
    for n in [0, 1, 6, 11, 48, 342] {
        for kind in 0..3 {
            let mut cases = vec![n, n + 1];
            if n > 0 {
                cases.extend([0, n / 2, n - 1]);
            }
            cases.sort_unstable();
            cases.dedup();
            for change in cases {
                check(n, kind, change);
            }
        }
    }
}
