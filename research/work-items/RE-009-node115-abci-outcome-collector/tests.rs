// Appended only in the --test build, which uses the default system allocator.
#[cfg(test)]
mod projection {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    static DROPS: AtomicUsize = AtomicUsize::new(0);

    #[unsafe(export_name = "opaque")]
    fn count(_: *mut Item) {
        DROPS.fetch_add(1, Relaxed);
    }

    fn row(key: u64) -> (u64, Bundle) {
        (
            key,
            Bundle {
                head: [key as u8; 32],
                items: (0..key % 3).map(|_| Item([key; 8])).collect(),
            },
        )
    }

    #[test]
    fn ownership_and_order() {
        for n in [0, 1, 2, 7, 31, 32, 63, 64, 65, 255] {
            let keys = (0..n).rev();
            let mut ring = VecDeque::with_capacity(n as usize + 1);
            ring.push_back(row(0));
            ring.extend(keys.clone().map(row));
            ring.pop_front();
            if n > 1 {
                let last = ring.pop_back().unwrap();
                ring.push_front(last);
                let last = ring.pop_back().unwrap();
                ring.push_front(last);
                assert!(!ring.as_slices().1.is_empty());
            }
            let tree: BTreeMap<_, _> = keys.clone().map(row).collect();
            let mut rotated = keys.collect::<Vec<_>>();
            if n > 1 {
                rotated.rotate_right(2);
            }
            for (input, order) in [
                (Rows::Ring(ring.into_iter()), rotated),
                (Rows::Tree(tree.into_iter()), (0..n).collect()),
            ] {
                DROPS.store(0, Relaxed);
                let out = consume(input, &u64::MAX);
                assert_eq!(out.len(), n as usize);
                for (b, k) in out.iter().zip(order) {
                    assert_eq!(b.head, [k as u8; 32]);
                    assert_eq!(b.items.len(), (k % 3) as usize);
                    assert!(b.items.iter().all(|i| i.0 == [k; 8]));
                }
                assert_eq!(DROPS.load(Relaxed), 0);
                drop(out);
                assert_eq!(DROPS.load(Relaxed), (0..n).map(|k| k as usize % 3).sum());
            }
        }
    }
}
