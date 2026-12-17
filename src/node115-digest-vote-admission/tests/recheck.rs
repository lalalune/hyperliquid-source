use node115_digest_support_gate::supports;
use node115_digest_vote_admission::{
    support::{Payload, SupportMap},
    tracker::*,
};
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn ordered_first_success_and_exact_probe_prefix() {
    for mask in 0u32..256 {
        for locked in 0..4 {
            let mut history = History::new();
            let mut expected = Vec::new();
            let mut probes = Vec::new();
            for (i, height) in [0, u64::MAX].into_iter().enumerate() {
                let entry = history.entry(height).or_default();
                for j in (0..4).rev() {
                    let id = 4 * i as u8 + j;
                    let s = entry.candidates.entry([id; 32]).or_default();
                    s.long.insert([id; 32], Payload([id; 72]));
                }
                if locked & (1 << i) != 0 {
                    entry.selected = Some([4 * i as u8 + 3; 32]);
                    continue;
                }
                let bits = (mask >> (4 * i)) & 15;
                let start = 4 * i as u8;
                probes.extend(start..=start + bits.trailing_zeros().min(3) as u8);
                if bits != 0 {
                    expected.push((height, start + bits.trailing_zeros() as u8));
                }
            }
            let mut seen = Vec::new();
            let rows = recheck(&mut history, |candidate| {
                let id = candidate.keys32.first().unwrap()[0];
                seen.push(id);
                mask & (1 << id) != 0
            });
            assert_eq!(seen, probes);
            assert_eq!(
                rows.iter()
                    .map(|r| (r.height, r.digest[0]))
                    .collect::<Vec<_>>(),
                expected
            );
            for row in rows {
                assert_eq!(history[&row.height].selected, Some(row.digest));
            }
            for (i, entry) in history.values().enumerate() {
                if locked & (1 << i) != 0 {
                    assert_eq!(entry.selected, Some([4 * i as u8 + 3; 32]));
                } else if (mask >> (4 * i)) & 15 == 0 {
                    assert_eq!(entry.selected, None);
                }
            }
        }
    }
}

#[test]
fn gate_edges_and_owned_maps() {
    let weights = BTreeMap::from([([1; 32], 2), ([2; 32], 1)]);
    let eligible = BTreeSet::from([[1; 20], [2; 20]]);
    for (factor, winner) in [
        (0.0, Some(2)),
        (-0.0, Some(2)),
        (0.5, Some(3)),
        (1.0, None),
        (f64::NAN, None),
    ] {
        let mut h = History::new();
        for id in 1..=3 {
            let s = h
                .entry(7)
                .or_default()
                .candidates
                .entry([id; 32])
                .or_default();
            s.short = SupportMap::Tree(BTreeMap::new());
            for k in 1..=2 {
                if k == 1 || id > 1 {
                    s.long.insert([k; 32], Payload([k; 72]));
                }
                if k == 1 || id != 2 {
                    s.short.insert([k; 20], Payload([k + 2; 72]));
                }
            }
        }
        let rows = recheck(&mut h, |c| {
            supports(&weights, &c.keys32, factor, &eligible, 2, &c.keys20)
        });
        assert_eq!(h[&7].selected, winner.map(|id| [id; 32]));
        assert_eq!(rows.len(), usize::from(winner.is_some()));
        if let Some(id) = winner {
            assert!(recheck(&mut h, |_| panic!()).is_empty());
            let s = h
                .get_mut(&7)
                .unwrap()
                .candidates
                .get_mut(&[id; 32])
                .unwrap();
            let prior = s.clone();
            s.long.insert([1; 32], Payload([99; 72]));
            s.short.insert([1; 20], Payload([98; 72]));
            assert_eq!(rows[0].support, prior);
        }
    }
}
