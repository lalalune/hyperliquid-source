// Offline comparison against the existing consensus crate.
use node115_consensus::{
    block_rules::BlockProposerProvider,
    proposer::{ProposerScheduleHistory, build_schedule, prepare_weights},
    round_progression::ProposerProvider,
};

fn main() {
    let [a, b, c] = [[1; 20], [2; 20], [3; 20]];
    for (stakes, positive, zero, first, spacing) in [
        ([1, 2000, 1021], c, a, 400, 603),
        ([1021, 2000, 1], a, c, 0, 603),
        ([1011, 990, 1021], c, a, 198, 300),
    ] {
        let rows = [a, b, c].into_iter().zip(stakes).collect::<Vec<_>>();
        let members = [a, c];
        let prepared = prepare_weights(&[], &members, &rows).unwrap();
        assert_eq!(prepared.threshold, 1011);
        assert_eq!(prepared.fallback, [(30, positive), (0, zero)]);

        // Closed-form event ranks from the target, independent of the Rust sort.
        let mut expected = vec![b; 10 * spacing];
        for j in 0..10 {
            let offset = first + j * spacing;
            expected[offset..offset + 3].fill(positive);
        }
        let filtered = expected.clone();
        expected[first + 1] = zero;
        let actual = build_schedule(&[], &members, &rows).unwrap();
        assert_eq!(actual.len(), expected.len());
        assert!(actual == expected);
        let mismatches: Vec<_> = actual
            .iter()
            .zip(filtered)
            .enumerate()
            .filter_map(|(i, (x, y))| (*x != y).then_some(i))
            .collect();
        assert_eq!(mismatches, [first + 1]);

        let history = ProposerScheduleHistory {
            jailed_snapshots: vec![(0, vec![])],
            stake_snapshots: vec![(0, rows)],
            extra_members: members.to_vec(),
            ..Default::default()
        };
        let len = expected.len() as u64;
        let residue = first as u64 + 1;
        let last = u64::MAX - (u64::MAX - residue) % len;
        for r in [
            residue - 1,
            residue,
            residue + 1,
            residue + len,
            last,
            u64::MAX,
        ] {
            let want = expected[(r % len) as usize];
            assert_eq!(history.proposer_for_block(r, 0).unwrap(), want);
            assert_eq!(history.proposer_for_round(r), Some(want));
            println!(
                "{stakes:?} round={r} residue={} key={} both providers agree",
                r % len,
                want[0]
            );
        }
        println!("matched {len}/{len} slots, early filter differs at {mismatches:?}");
    }
    let rows = [(a, 1011), (b, 1000), (c, 1011)];
    let p = prepare_weights(&[], &[a, c], &rows).unwrap();
    assert_eq!(p.fallback, [(0, c), (0, a)]);
    assert_eq!(build_schedule(&[], &[a, c], &rows).unwrap(), vec![b; 3000]);
    println!("both members at threshold: no replacement event, 3000/3000 direct keys");
}
