use model::rehash::{Guard, Table};
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

static BUDGET: AtomicUsize = AtomicUsize::new(usize::MAX);
static DROPS: AtomicUsize = AtomicUsize::new(0);
#[derive(Default)]
struct Cluster;
impl Hasher for Cluster {
    fn write(&mut self, _: &[u8]) {}
    fn finish(&self) -> u64 {
        assert_ne!(BUDGET.fetch_sub(1, Relaxed), 0, "synthetic stop");
        0
    }
}
struct Row([u8; 56]);
impl Drop for Row {
    fn drop(&mut self) {
        std::hint::black_box(self.0);
        DROPS.fetch_add(1, Relaxed);
    }
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    assert_eq!(size_of::<(u64, Row)>(), 64);
    for done in 0..13 {
        let mut map = HashMap::<u64, Row, BuildHasherDefault<Cluster>>::default();
        for i in 0..28 {
            map.insert(i, Row([i as u8; 56]));
        }
        for i in 13..28 {
            map.remove(&i);
        }
        assert_eq!((map.len(), map.capacity()), (13, 13));
        DROPS.store(0, Relaxed);
        BUDGET.store(done, Relaxed);
        let stop = catch_unwind(AssertUnwindSafe(|| map.reserve(1))).unwrap_err();
        assert!(
            stop.downcast_ref::<String>()
                .is_some_and(|s| s.contains("synthetic stop"))
        );
        BUDGET.store(usize::MAX, Relaxed);
        let mut ctrl = [255; 48];
        ctrl[..done].fill(0);
        ctrl[done..13].fill(128);
        ctrl.copy_within(0..16, 32);
        let mut guard = Guard {
            controls: &mut ctrl,
            items: 13,
            growth_left: 0,
        };
        let mut drops = 0;
        guard.unwind(Table::Addresses(&mut |_, _, _| drops += 1));
        assert_eq!(
            (map.len(), map.capacity(), DROPS.load(Relaxed)),
            (guard.items, guard.items + guard.growth_left, drops)
        );
        for i in 0..13 {
            assert_eq!(
                map.get(&(i as u64)).map(|v| v.0[0]),
                (i < done).then_some(i as u8)
            );
        }
        println!(
            "completed={done} len={} capacity={} drops={drops}",
            map.len(),
            map.capacity()
        );
    }
}
