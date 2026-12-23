// Only our local reconstruction runs. The TSVs are committed offline inputs.
use super::*;
use std::fs;

fn expected(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64);
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

#[test]
fn frozen_emulation() {
    let cases = fs::read_to_string(
        "research/work-items/RE-010-node115-l1-shared-behavior-emulation/vectors.tsv",
    )
    .unwrap();
    let mut count = 0;
    for line in cases
        .lines()
        .filter(|line| line.starts_with("event_context_id\t"))
    {
        let fields: Vec<_> = line.split('\t').collect();
        let args: Vec<u64> = fields[1].split(':').map(|s| s.parse().unwrap()).collect();
        assert_eq!(args.len(), 4);
        assert_eq!(fields[2], "ok");
        let got = event_context(args[0].try_into().unwrap(), args[1], args[2], args[3]);
        assert_eq!(got, expected(fields[3]), "{}", fields[4]);
        count += 1;
    }
    assert_eq!(count, 20);
    println!("retained #115 emulation cases {count}");
}

#[test]
fn independent_oracle() {
    let cases = fs::read_to_string("src/node115-event-context-id/tests/cases.tsv").unwrap();
    let mut counts = [0; 3];
    let mut changed_rotation = 0;
    for line in cases.lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let word = |i: usize| u64::from_str_radix(f[i], 16).unwrap();
        let (m, a, b, c) = (f[2].parse().unwrap(), word(3), word(4), word(5));
        let lane = match f[6] {
            "arith" => {
                let actual = arithmetic(a, b, c);
                assert_eq!(actual, expected(f[8]));
                let mut other = rustc_hash_new::FxHasher::with_seed(8);
                use std::hash::{Hash, Hasher};
                (a, b, c).hash(&mut other);
                changed_rotation += usize::from(other.finish().to_be_bytes() != actual[..8]);
                0
            }
            "abi" => 1,
            "msgpack" => 2,
            _ => panic!("unexpected branch"),
        };
        counts[lane] += 1;
        assert_eq!(event_context(m, a, b, c), expected(f[9]), "{}", f[0]);
    }
    assert_eq!(counts.iter().sum::<usize>(), 613);
    assert!(counts.iter().all(|&n| n > 0));
    assert!(changed_rotation > 0);
    println!("oracle cases by branch [arithmetic, ABI, MessagePack] {counts:?}");
    println!(
        "2.1.1 first arithmetic lanes changed {changed_rotation}/{}",
        counts[0]
    );
}

#[test]
fn thresholds_and_all_overlay_widths() {
    let lengths: [u64; 9] = std::array::from_fn(|i| if i == 0 { 0 } else { 1u64 << (8 * (i - 1)) });
    let mut n = 0usize;
    for m in [0, 1, 2, 3, 255] {
        for a in lengths.into_iter().chain(
            [0xdf59bc0u64, 0x19067a34, 0xd377be0, 0x2a166de8]
                .into_iter()
                .flat_map(|x| [x - 1, x, x + 1]),
        ) {
            for b in lengths {
                for c in lengths {
                    assert_eq!(
                        event_context(m, a, b, c),
                        node115_event_context_id::event_context(m, a, b, c)
                    );
                    n += 1;
                }
            }
        }
    }
    assert_eq!(n, 8505);
    println!("model comparisons {n}");
}
