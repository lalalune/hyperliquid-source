use node115_digest_vote_admission::{
    history::*,
    support::Payload,
    tracker::{History, Vote, record},
};
use std::collections::{BTreeMap, VecDeque};

#[test]
fn borrowed_in_logical_order_across_ring_and_tree() {
    for n in [0, 1, 9, 10, 11, 1099, 1100, 1101, 2200, 2201] {
        let mut rows = VecDeque::with_capacity(n + 15);
        let tree: BTreeMap<_, _> = (0..n).map(|i| (7 * i as u64 + 31, [i as u64; 9])).collect();
        for split in 0..=10.min(n) {
            rows.clear();
            rows.resize(rows.capacity() - split, (0, [0; 9]));
            rows.extend(tree.iter().take(split).map(|(&k, &v)| (k, v)));
            rows.drain(..rows.capacity() - split);
            rows.extend(tree.iter().skip(split).map(|(&k, &v)| (k, v)));
            if split > 0 && split < n {
                assert_eq!(rows.as_slices().0.len(), split);
            }
            let flat = || Heights::Flat(rows.iter());
            let sorted = || Heights::Tree(tree.iter());
            let expected: Vec<_> = tree.keys().take(10).collect();
            for iter in [flat(), sorted()] {
                assert_eq!(
                    inspection_prefix(iter).as_ref(),
                    (n > 1100).then_some(&expected)
                );
            }
            for limit in [0, 1, 2, 3, 4, 5, 9, 10, 11, usize::MAX] {
                let refs = collect_keys(flat().take(limit));
                assert_eq!(refs.len(), n.min(limit));
                let tree_refs = collect_keys(sorted().take(limit));
                assert_eq!(refs, tree_refs);
                // #115 0x2376a0f empty descriptor, 0x2376a2b..5a capacity floor.
                let count = n.min(limit);
                let capacity = if count == 0 { 0 } else { count.max(4) };
                assert_eq!(refs.capacity(), capacity);
                assert_eq!(tree_refs.capacity(), capacity);
                for (i, key) in refs.iter().enumerate() {
                    assert!(std::ptr::eq(*key, &rows[i].0));
                }
            }
        }
    }
}

#[test]
fn post_loop_count_includes_new_height_and_does_not_prune() {
    let mut history = History::new();
    for h in 1..=1100 {
        history.entry(h).or_default();
    }
    let vote = |eligible| Vote {
        height: 0,
        digest: [0; 32],
        long: None,
        short: Some(([4; 20], eligible)),
        payload: Payload([0; 72]),
    };
    for eligible in [false, true] {
        record(&mut history, vote(eligible), |_| false);
        let before = history.clone();
        let image = inspection_prefix(Heights::Tree(history.iter()));
        assert_eq!(image, eligible.then(|| history.keys().take(10).collect()));
        assert_eq!(history, before);
    }
}
