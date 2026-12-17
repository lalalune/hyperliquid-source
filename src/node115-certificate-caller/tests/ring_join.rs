use node115_certificate_caller::replay_timeout_ring_join;
use node115_nested_certificate_decision::{
    Context, StakeSetProvider,
    stake::{StakeMap, StakeSet},
};
struct Provider(StakeSet);
impl StakeSetProvider for Provider {
    fn stake_set(&self, _: &Context, r: u64) -> Option<&StakeSet> {
        assert_eq!(r, 81);
        Some(&self.0)
    }
}

#[test]
fn reclaimed_spans() {
    let ctx = Context {
        pair: [3, 4],
        quorum_fraction_bits: 0,
    };
    let slots: [_; 5] = std::array::from_fn(|i| {
        let mut row = [0; 104];
        row[..20].copy_from_slice(&[i as u8; 20]);
        row[24] = 12;
        row[32] = i as u8;
        row
    });
    // Explicit physical addresses and slot identities, including equality
    // at the end, a head one capacity ahead and a full wrapped buffer.
    for (head, live, address, left, right) in [
        (0, 1, 4096, &[0][..], &[][..]),
        (2, 3, 4304, &[2, 3, 4], &[]),
        (4, 2, 4512, &[4], &[0]),
        (8, 5, 4408, &[3, 4], &[0, 1, 2]),
        (5, 5, 4096, &[0, 1, 2, 3, 4], &[]),
    ] {
        let keys: Vec<_> = left.iter().chain(right).map(|&k| [k; 20]).collect();
        let provider = Provider(StakeSet {
            stakes: StakeMap::tree(keys.iter().map(|&key| (key, 1))),
            validator_count: keys.len() as u64,
            validators: keys.into_iter().collect(),
        });
        let mut tc = [0; 144];
        for (i, x) in [
            (48, 12u64),
            (64, 81),
            (104, 5),
            (112, 4096),
            (120, head),
            (128, live),
            (136, 13),
        ] {
            tc[i..i + 8].copy_from_slice(&x.to_le_bytes());
        }
        for fail in 0..=3 {
            if fail == 2 && right.is_empty() {
                continue;
            }
            let mut calls = 0;
            let mut out = [77; 72];
            replay_timeout_ring_join(
                &mut out,
                &tc,
                0,
                &ctx,
                &provider,
                [0; 72],
                &slots,
                |dst, _, _| dst[0] = if fail == 3 { 7 } else { 46 },
                |set, pair, round, addr, rows| {
                    assert!(std::ptr::eq(set, &provider.0));
                    assert_eq!((pair, round), ([3, 4], 13));
                    let (expected, ids) = [(address, left), (4096, right)][calls];
                    assert_eq!(addr, expected);
                    assert_eq!(rows.iter().map(|r| r.signature[0]).collect::<Vec<_>>(), ids);
                    calls += 1;
                    let mut result = [calls as u8; 72];
                    result[0] = if fail == calls { 9 } else { 46 };
                    result
                },
            )
            .unwrap();
            assert_eq!(calls, [2, 1, 2, 0][fail]);
            if fail == 3 {
                assert_eq!(out[0], 7);
            } else {
                let mut expected = if fail == 0 {
                    [77; 72]
                } else {
                    [fail as u8; 72]
                };
                expected[0] = if fail == 0 { 46 } else { 9 };
                assert_eq!(out, expected);
            }
        }
    }
}
