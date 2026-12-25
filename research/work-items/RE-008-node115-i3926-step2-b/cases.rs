// MIT. Standalone synthetic fixtures. Enable logging only around the walk.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering::SeqCst};
struct Record;
#[global_allocator]
static LOGGER: Record = Record;
static ENABLED: AtomicBool = AtomicBool::new(false);
static USED: AtomicUsize = AtomicUsize::new(0);
static LOG: [AtomicI32; 128] = [const { AtomicI32::new(0) }; 128];
fn record(event: i32) {
    if ENABLED.load(SeqCst) {
        if let Some(slot) = LOG.get(USED.fetch_add(1, SeqCst)) {
            slot.store(event, SeqCst);
        }
    }
}
// SAFETY: forward each request unchanged to System. Recording uses fixed
// atomics and neither allocates nor unwinds on exhaustion.
unsafe impl GlobalAlloc for Record {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        record(l.size() as i32);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        record((l.size() as i32).wrapping_neg());
        unsafe { System.dealloc(p, l) }
    }
}
fn k(i: u8) -> Key {
    let mut k = [0; 32];
    k[31] = i;
    k
}
fn qc(parent: u8, r: u64) -> Qc {
    Qc(Rows::Small(VecDeque::new()), [0, 0, r, 0, 0], k(parent))
}
fn main() {
    let [tree, kind, n, end]: [u8; 4] = std::env::args()
        .skip(1)
        .map(|v| v.parse().unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let mut rows = VecDeque::with_capacity(16);
    for i in 1..=13 {
        let txs = match i {
            12 => (1..=n).rev().map(k).collect(),
            7 => (1..=n + 1).map(k).collect(),
            _ => vec![k(222)],
        };
        let (parent, r) = match i {
            12 => (7, if matches!(end, 5 | 10) { u64::MAX } else { 5 }),
            7 => (
                match end {
                    1 | 6 => 14,
                    3 | 4 | 7 => 0,
                    _ => 2,
                },
                4,
            ),
            _ => (0, if i == 2 && end == 2 { 1 } else { 2 }),
        };
        let link = match kind {
            0 => Parent::Simple(qc(parent, r)),
            1 | 2 => {
                let high = qc(if kind == 1 { parent } else { 15 }, 0);
                let extra = (kind == 2).then(|| qc(parent, 0));
                Parent::Composite(Composite(
                    Timeout(high, Rows::Small(VecDeque::new()), r),
                    extra,
                ))
            }
            _ => unreachable!(),
        };
        rows.push_back((k(i), Block(txs, link, [0; 104])));
    }
    let pending = if tree == 0 {
        // Cycle ten rows through the front, then reorder the values in place.
        for _ in 0..10 {
            let pair = rows.pop_front().unwrap();
            rows.push_back(pair);
        }
        for j in 0..13 {
            let at = rows.iter().position(|r| r.0 == k(j as u8 + 1)).unwrap();
            rows.swap(j, at);
        }
        assert_eq!(rows.as_slices().0.len(), 6);
        L1Map::Small(rows)
    } else {
        let mut map = BTreeMap::new();
        if tree == 2 {
            rows.clear();
        }
        if tree == 3 {
            rows[11].0 = k(14);
            rows.swap(11, 12);
        }
        for (k, b) in rows {
            map.insert(k, b);
        }
        L1Map::Large(map)
    };
    let s = Store {
        prefix: [0; 65],
        pending,
        gap: [0; 20],
        committed: match end {
            5 => u64::MAX,
            10 => u64::MAX - 1,
            _ => 3,
        },
        zero: match end {
            3 | 8 => 3,
            7 => 2,
            _ => 4,
        },
    };
    let first = qc(
        match end {
            8 => 0,
            9 => 14,
            _ => 12,
        },
        0,
    );
    if end == 6 {
        LazyLock::force(&ARGUMENTS);
    }
    ENABLED.store(true, SeqCst);
    let result = walk(&s, &first);
    ENABLED.store(false, SeqCst);
    let (tag, keys) = match result {
        Ok(set) => (0, set.into_iter().collect::<Vec<_>>()),
        Err(key) => (1, vec![key]),
    };
    assert!(keys.iter().all(|k| k[..31] == [0; 31]));
    println!("{tag} {:?}", keys.iter().map(|k| k[31]).collect::<Vec<_>>());
    for event in &LOG[..USED.load(SeqCst)] {
        match event.load(SeqCst) {
            0 => print!("once "),
            n => print!("{n:+} "),
        }
    }
    println!();
}
