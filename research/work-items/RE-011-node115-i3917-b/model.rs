// Observe Layout sizes without allocating inside the allocator.
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
static EVENTS: [AtomicUsize; 32] = [const { AtomicUsize::new(0) }; 32];
static COUNT: AtomicUsize = AtomicUsize::new(32);
struct Recorder;
#[global_allocator]
static HEAP: Recorder = Recorder;
unsafe impl GlobalAlloc for Recorder {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if let Some(slot) = EVENTS.get(COUNT.fetch_add(1, SeqCst)) {
            slot.store(l.size(), SeqCst);
        }
        System.dealloc(p, l)
    }
}
type Vote = [u64; 9];
#[allow(dead_code)]
enum Map<K> {
    Ring(VecDeque<(K, Vote)>),
    Tree(BTreeMap<K, Vote>),
}
type Pair = (Map<[u8; 32]>, Map<()>);
fn trace(name: &str, map: BTreeMap<(), Pair>) {
    let iter = std::hint::black_box(map.into_iter());
    COUNT.store(0, SeqCst);
    drop(iter);
    let n = COUNT.swap(32, SeqCst);
    print!("{name}");
    for e in &EVENTS[..n] {
        print!(" {}", e.load(SeqCst));
    }
    println!();
}
fn main() {
    assert_eq!(size_of::<Pair>(), 64);
    assert_eq!(
        size_of::<std::collections::btree_map::IntoIter<(), Pair>>(),
        72
    );
    trace("absent", BTreeMap::new());
    let mut map = BTreeMap::new();
    map.insert((), (Map::Ring(VecDeque::new()), Map::Tree(BTreeMap::new())));
    map.remove(&());
    trace("vacated", map);
    for (name, a, b) in [("rings", 3, 5), ("second", 0, 2), ("first", 7, 0)] {
        let mut map = BTreeMap::new();
        map.insert(
            (),
            (
                Map::Ring(VecDeque::with_capacity(a)),
                Map::Ring(VecDeque::with_capacity(b)),
            ),
        );
        trace(name, map);
    }
    for (name, n) in [("leaf", 1), ("split", 12)] {
        let mut first = BTreeMap::new();
        for i in 0..n {
            first.insert([i; 32], [0; 9]);
        }
        let mut map = BTreeMap::new();
        map.insert(
            (),
            (Map::Tree(first), Map::Tree(BTreeMap::from([((), [0; 9])]))),
        );
        trace(name, map);
    }
}
