use model::rehash::{Guard, release::SizedRelease};
use std::{
    cell::RefCell,
    collections::HashMap,
    hash::{BuildHasherDefault, Hasher},
    panic::{AssertUnwindSafe, catch_unwind},
};

type Map = HashMap<u64, Row, BuildHasherDefault<Cluster>>;
#[derive(Default)]
struct Cluster(u64);
#[derive(Default)]
struct Watch {
    remaining: usize,
    hashes: Vec<u64>,
    drops: Vec<usize>,
}
thread_local! {static WATCH:RefCell<Option<Watch>>=const{RefCell::new(None)};}
fn digest(k: u64) -> u64 {
    ((k * 37 & 127) << 57) | (k >> 32)
}
impl Hasher for Cluster {
    fn write(&mut self, _: &[u8]) {
        unreachable!()
    }
    fn write_u64(&mut self, k: u64) {
        self.0 = k
    }
    fn finish(&self) -> u64 {
        WATCH.with_borrow_mut(|watch| {
            if let Some(w) = watch {
                w.hashes.push(self.0);
                if w.remaining == 0 {
                    panic!("hash stop")
                }
                w.remaining -= 1;
            }
        });
        digest(self.0)
    }
}
struct Row([u64; 7]);
impl Drop for Row {
    fn drop(&mut self) {
        WATCH.with_borrow_mut(|watch| {
            if let Some(w) = watch {
                w.drops.push(self.0[2] as usize - 256)
            }
        });
    }
}
fn entry(k: u64) -> Row {
    Row([
        k + 1,
        k + 2,
        256 + 4096 * (k & 0xffff),
        3,
        k + 5,
        k + 6,
        k + 7,
    ])
}
fn index(ctrl: usize, k: &u64) -> usize {
    let diff = ctrl - k as *const _ as usize;
    assert_eq!(diff % 64, 0);
    diff / 64 - 1
}
fn image(k: u64, row: &Row) -> [u8; 64] {
    let mut out = [0; 64];
    for (chunk, v) in out.chunks_exact_mut(8).zip([k].iter().chain(row.0.iter())) {
        chunk.copy_from_slice(&v.to_le_bytes())
    }
    out
}
fn run(n: usize, home: usize, keep: usize, done: usize) -> (usize, usize) {
    let cap = n * 7 / 8;
    let mut map = Map::with_capacity_and_hasher(cap, Default::default());
    let key = |i: usize| ((home as u64) << 32) + i as u64;
    for i in 0..cap {
        map.insert(key(i), entry(key(i)));
    }
    let first = map.get_key_value(&key(0)).unwrap().0;
    let ctrl = first as *const _ as usize + 64 * (home + 1);
    let mut rows = vec![[0; 64]; n];
    let mut tags = vec![255; n + 16];
    for (k, row) in &map {
        let idx = index(ctrl, k);
        rows[idx] = image(*k, row);
        tags[idx] = 128;
    }
    // Keep the first and final cluster members so wrapped rows can displace
    // a pending row at home. Saturation before deletion forces compacting reserve.
    for i in 1..=cap - keep {
        map.remove(&key(i)).unwrap();
    }
    assert_eq!((map.len(), map.capacity()), (keep, keep));
    for k in map.keys() {
        tags[index(ctrl, k)] = (digest(*k) >> 57) as u8;
    }
    tags.copy_within(..16, n);
    let before = rows.clone();
    WATCH.with_borrow_mut(|w| {
        *w = Some(Watch {
            remaining: done,
            ..Default::default()
        })
    });
    let actual = catch_unwind(AssertUnwindSafe(|| map.reserve(1)));
    let w = WATCH.take().unwrap();
    if let Err(e) = &actual {
        assert_eq!(e.downcast_ref::<&str>(), Some(&"hash stop"));
    }
    let mut guard = Guard {
        controls: &mut tags,
        items: keep,
        growth_left: 0,
    };
    let mut hashes = vec![];
    let mut drops = vec![];
    let result = guard.compact(
        &mut rows,
        |row| {
            let k = u64::from_le_bytes(row[..8].try_into().unwrap());
            hashes.push(k);
            if hashes.len() > done {
                Err(())
            } else {
                Ok(digest(k))
            }
        },
        Some(&mut |SizedRelease { base, bytes, flags }| {
            assert_eq!((bytes, flags), (276, 0));
            drops.push(base)
        }),
    );
    assert_eq!(actual.is_ok(), result.is_ok());
    assert_eq!(actual.is_ok(), done == keep);
    assert_eq!(w.hashes.len(), (done + 1).min(keep));
    assert_eq!(w.drops.len(), keep - done);
    assert_eq!(hashes, w.hashes);
    assert_eq!(drops, w.drops);
    assert_eq!(
        (guard.items, guard.growth_left),
        (map.len(), map.capacity() - map.len())
    );
    let mut expected = vec![255; n + 16];
    let mut moved = 0;
    for (k, row) in &map {
        let i = index(ctrl, k);
        expected[i] = (digest(*k) >> 57) as u8;
        assert_eq!(rows[i], image(*k, row));
        moved += usize::from(before[i] != rows[i]);
    }
    expected.copy_within(..16, n);
    assert_eq!(guard.controls, expected);
    let swaps = usize::from(
        map.get_key_value(&key(0))
            .is_some_and(|(k, _)| index(ctrl, k) != home),
    );
    (moved, swaps)
}
fn main() {
    std::panic::set_hook(Box::new(|e| {
        if e.payload().downcast_ref::<&str>() != Some(&"hash stop") {
            eprintln!("{e}")
        }
    }));
    assert_eq!(size_of::<(u64, Row)>(), 64);
    for (n, home, keep) in [
        (32, 0, 13),
        (64, 32, 27),
        (64, 57, 24),
        (128, 96, 55),
        (128, 115, 50),
        (256, 189, 110),
    ] {
        let (moved, swaps) = run(n, home, keep, keep);
        for done in 0..keep {
            run(n, home, keep, done);
        }
        println!(
            "buckets={n} home={home} live={keep} moved={moved} displaced_first={swaps} stops={keep}"
        );
    }
}
