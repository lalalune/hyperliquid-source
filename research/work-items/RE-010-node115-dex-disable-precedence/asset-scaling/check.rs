use dex_registry::registry::{asset::*, oracle::*, Pdi, RegistrationAssetStep};
use std::io::{self, BufRead};
type State = Clearinghouse<AssetMetadata>;
fn empty() -> State {
    State {
        metadata: AssetMetadata {
            pdi: Pdi(3),
            records: vec![],
        },
        oracle: vec![],
        tracked: Some(Default::default()),
        overrides: Some(Default::default()),
    }
}
fn main() {
    let mut accepted = 0;
    let mut total = 0;
    let mut mutations = [0; 3];
    for line in io::stdin().lock().lines().skip(1) {
        let line = line.unwrap();
        let f: Vec<_> = line.split('\t').collect();
        let digits: u8 = f[6].parse().unwrap();
        if f[5] != "2" || digits > 6 {
            continue;
        }
        total += 1;
        let words = [
            u32::from_str_radix(&f[1][2..], 16).unwrap(),
            f[2].parse().unwrap(),
            f[3].parse().unwrap(),
            f[4].parse().unwrap(),
        ];
        let payload: [u8; 16] = words.map(u32::to_le_bytes).concat().try_into().unwrap();
        let expected = f[8].parse::<u64>().ok().filter(|&v| v != 0);
        assert_eq!(f[7] == "ok", !f[8].is_empty());
        let run = |bytes, precision| {
            let mut s = empty();
            let mut step = OracleStep {
                stamp: [1; 12],
                check_asset: |_: &State, _: &State| Ok([1, 9]),
                register_metadata: |m: &mut AssetMetadata| {
                    m.register_parsed(
                        AssetRecord {
                            name: b"p".to_vec(),
                            key: 1,
                            flag: 0,
                            decimals: precision,
                        },
                        b"fixture",
                        |_| unreachable!(),
                        |_| Ok::<_, u16>(bytes),
                    )
                },
            };
            let checked = step.check(&s, &empty()).unwrap();
            let result = step.apply(&mut s, checked);
            let n = usize::from(result.is_ok());
            assert_eq!(
                [
                    s.metadata.records.len(),
                    s.oracle.len(),
                    s.tracked.unwrap().len(),
                    s.overrides.unwrap().len()
                ],
                [n; 4]
            );
            match result {
                Ok([30000, v]) => {
                    assert!(s.oracle[0].iter().all(|r| r.values == [v, v]));
                    Some(v)
                }
                Err(AppendError::Rejected(AssetFailure::RolledBack)) => None,
                other => panic!("{other:?}"),
            }
        };
        let actual = run(payload, 6 - digits);
        assert_eq!(actual, expected, "{line}");
        accepted += usize::from(actual.is_some());
        let mut swapped = payload;
        swapped[4..12].rotate_left(4);
        mutations[0] += usize::from(run(swapped, 6 - digits) != actual);
        mutations[1] += usize::from(run(payload, digits) != actual);
        mutations[2] += usize::from(f[8] == "0");
        println!("{total} {digits} {actual:?}");
    }
    assert_eq!((total, accepted), (250, 158));
    assert!(mutations.iter().all(|x| *x > 0));
    println!("cases={total} accepted={accepted} rolled_back={} differing_swap_precision_zero={mutations:?}",total-accepted);
}
