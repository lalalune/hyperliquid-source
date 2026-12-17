use node115_position_transition::{physical::Storage, tree::*};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

// Single-threaded probe. Capture only System releases inside one map operation.
// No allocation, dereference, formatting or unwinding in the recorder.
struct Observer;
static ON: AtomicBool = AtomicBool::new(false);
static N: AtomicUsize = AtomicUsize::new(0);
static LOG: [(AtomicUsize, AtomicUsize); 64] =
    [const { (AtomicUsize::new(0), AtomicUsize::new(0)) }; 64];
#[global_allocator]
static ALLOC: Observer = Observer;
unsafe impl GlobalAlloc for Observer {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, l: Layout) {
        if ON.load(Relaxed) {
            if let Some((p, s)) = LOG.get(N.fetch_add(1, Relaxed)) {
                p.store(ptr as usize, Relaxed);
                s.store(l.size(), Relaxed);
            }
        }
        unsafe { System.dealloc(ptr, l) }
    }
}
fn observe<T>(
    ids: &BTreeMap<usize, usize>,
    events: &mut Vec<(usize, usize)>,
    op: impl FnOnce() -> T,
) -> T {
    N.store(0, Relaxed);
    ON.store(true, Relaxed);
    let v = op();
    ON.store(false, Relaxed);
    for (p, s) in &LOG[..N.load(Relaxed)] {
        events.push((ids[&p.load(Relaxed)], s.load(Relaxed)));
    }
    v
}
fn image() -> Vec<u8> {
    let mut v = vec![0; 40];
    v[7] = 128;
    v
}
fn main() {
    let mut totals = [0; 6];
    for n in [12usize, 31, 32, 33, 64, 93, 257, 1024, 2048] {
        for mode in 0..4 {
            let mut keys: Vec<_> = (0..n as u64).map(|i| i * 2).collect();
            let mut seed = 3916u64;
            let mut shuffle = |v: &mut [u64]| {
                for i in 1..v.len() {
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                    v.swap(i, (seed >> 32) as usize % (i + 1));
                }
            };
            if mode == 3 {
                shuffle(&mut keys)
            }
            for stop in [0, n / 2, 32.min(n), n] {
                let mut src = image();
                let mut map = BTreeMap::new();
                for &k in &keys {
                    let mut v = [0u8; 64];
                    v[56..].copy_from_slice(&k.to_le_bytes());
                    upsert_growing(&mut src, 8, k, v).unwrap();
                    map.insert(k, v);
                }
                let mut ids = BTreeMap::new();
                consume_order(&src, |event| {
                    if let Visit::Row {
                        node, slot, key, ..
                    } = event
                    {
                        let (k, v) = map.get_key_value(&key).unwrap();
                        let addr = v.as_ptr() as usize - slot * 64;
                        assert_eq!(k as *const u64 as usize - addr, 0x2c8 + 8 * slot);
                        assert_eq!(*ids.entry(addr).or_insert(node), node);
                    }
                })
                .unwrap();
                let mut tree = RemovalTree::new(src.clone()).unwrap();
                let mut seq = keys.clone();
                if mode == 1 {
                    seq.reverse()
                }
                if mode == 2 {
                    shuffle(&mut seq)
                }
                seq.truncate(n - stop);
                let caller = n <= 64 && mode == 0;
                let mut dst = image();
                let (mut expected, mut seen) = (vec![], vec![]);
                for key in seq.into_iter().chain([u64::MAX]) {
                    if caller {
                        upsert_growing(&mut dst, 8, key, [0; 64]).unwrap();
                    }
                    let v = observe(&ids, &mut expected, || map.remove(&key));
                    assert_eq!(tree.remove_with_release(key, |a, b| seen.push((a, b))), v);
                    assert_eq!(seen, expected, "deletion");
                    totals[0] += 1;
                    if caller && tree.len() < 32 {
                        break;
                    }
                }
                totals[1] += seen.len();
                let before = seen.len();
                let mut cursor = tree.into_cursor();
                let mut it = map.into_iter();
                loop {
                    let v = observe(&ids, &mut expected, || it.next());
                    assert_eq!(cursor.next_with_release(|a, b| seen.push((a, b))), v);
                    assert_eq!(seen, expected, "cursor");
                    totals[2] += 1;
                    if v.is_none() {
                        break;
                    }
                }
                assert_eq!(cursor.next_with_release(|_, _| panic!()), None);
                assert_eq!(seen.len(), ids.len());
                totals[3] += seen.len() - before;
                totals[4] += seen.iter().filter(|e| e.1 == 0x388).count();
                if caller {
                    let mut merged = vec![];
                    Storage::Tree(dst)
                        .combine_with_source_releases(
                            Storage::Tree(src),
                            |_, _| {},
                            |a, b| merged.push((a, b)),
                        )
                        .unwrap();
                    assert_eq!(merged, expected, "caller");
                    totals[5] += 1;
                }
            }
        }
    }
    println!(
        "remove calls, repair releases, next calls, drain releases, internal releases, caller runs: {totals:?}"
    );
}
