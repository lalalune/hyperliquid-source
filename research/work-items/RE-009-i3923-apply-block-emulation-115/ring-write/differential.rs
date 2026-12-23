use node115_abci::apply_block_115::HistoryMapRepr::VecDeque as Ring;
use std::collections::VecDeque;

fn main() {
    let mut cases = 0;
    let mut declines = 0;
    for n in 0..=65usize {
        for cap in [n, n + 1, n + 7] {
            for head in 0..cap.max(1) {
                let rows: Vec<_> = (0..n).map(|i| (2 * i as u64 + 1, [i as u8; 32])).collect();
                for k in 0..=2 * n as u64 {
                    let mut model = Ring {
                        cap: cap as u64,
                        head: head as u64,
                        entries: rows.clone(),
                    };
                    let before = model.clone();
                    let got = model.publish_ring_row(k, [254; 32]);
                    if n >= 64 && k % 2 == 0 {
                        assert_eq!(got, None);
                        assert_eq!(before, model);
                        declines += 1;
                        continue;
                    }
                    let mut q = VecDeque::with_capacity(cap);
                    q.resize(cap, (0, [0; 32]));
                    q.rotate_left(head);
                    q.truncate(n);
                    for (v, r) in q.iter_mut().zip(&rows) {
                        *v = *r;
                    }
                    let old = match q.binary_search_by_key(&k, |r| r.0) {
                        Ok(at) => Some(std::mem::replace(&mut q[at].1, [254; 32])),
                        Err(at) => {
                            q.insert(at, (k, [254; 32]));
                            None
                        }
                    };
                    let cutoff = if q.len() > 50 {
                        q = q.split_off(q.len() - 50);
                        Some(q[0].0)
                    } else {
                        None
                    };
                    assert_eq!(got, Some((old, cutoff)));
                    let entries = q.iter().copied().collect();
                    // Filling unused slots exposes the physical split without unsafe access.
                    q.resize(q.capacity(), (0, [0; 32]));
                    let want = Ring {
                        cap: q.capacity() as u64,
                        head: q.as_slices().1.len() as u64,
                        entries,
                    };
                    assert_eq!(model, want, "n={n} cap={cap} head={head} k={k}");
                    cases += 1;
                }
            }
        }
    }
    for (cap, head, keys) in [
        (1, 1, vec![1]),
        (1, 0, vec![1, 2]),
        (2, 0, vec![2, 1]),
        (2, 0, vec![1, 1]),
        (1 << 63, 0, vec![]),
    ] {
        let mut m = Ring {
            cap,
            head,
            entries: keys.into_iter().map(|k| (k, [0; 32])).collect(),
        };
        let before = m.clone();
        assert_eq!(m.publish_ring_row(2, [1; 32]), None);
        assert_eq!(m, before);
    }
    println!("matched={cases} promotion_declines={declines} invalid_unchanged=5");
}
