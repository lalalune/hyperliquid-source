//! Replays the vectors that `research/work-items/RE-001-i3914-l1-shared-ownership-spot-sum/verify.py`
//! ran through node #115 `0x3bf4cb0` (static interpretation of the target bytes; the node never ran).

use l1_shared::sweep_valuation::{spot_total, Priced, SweepPanic};

#[test]
fn target_vectors() {
    let text = include_str!("spot_total_vectors.tsv");
    let (mut count, mut panics) = (0, 0);
    for line in text.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 5, "{line}");
        let rows: u64 = cols[0].parse().unwrap();
        let exempt: Vec<u64> = cols[1].split(',').filter(|s| !s.is_empty()).map(|s| s.parse().unwrap()).collect();
        let fixtures: Vec<[u64; 5]> = cols[2]
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|s| {
                let v: Vec<u64> = s.split(':').map(|x| x.parse().unwrap()).collect();
                [v[0], v[1], v[2], v[3], v[4]]
            })
            .collect();
        let entries: Vec<(u64, u64)> = fixtures.iter().map(|f| (f[0], f[1])).collect();
        let mut priced = fixtures.iter().filter(|f| f[0] != 0);
        let got = spot_total(
            &entries,
            |token, amount| {
                let f = priced.next().expect("one pricing per nonzero token");
                assert_eq!((f[0], f[1]), (token, amount));
                Priced { rate: f[2], value: (f[3] & 1 == 1).then_some(f[4]) }
            },
            rows,
            |token| exempt.contains(&token),
        );
        match got {
            Ok(r) => assert_eq!((r.value.to_string(), r.diagnostics.to_string()), (cols[3].into(), cols[4].into()), "{line}"),
            Err(e) => {
                assert_eq!((e, cols[3], cols[4]), (SweepPanic::NoTokenRow, "panic:row", "-"), "{line}");
                panics += 1;
            }
        }
        count += 1;
    }
    assert_eq!((count, panics), (903, 322));
}
