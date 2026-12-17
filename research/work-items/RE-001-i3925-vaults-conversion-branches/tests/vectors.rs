//! Replay the RE-010 target interpreter's standalone conversion rows.
use node115_vault_weight_update::amount::AmountStore;
use vault_extra_conversion::{convert, ConversionError};

const INPUT: &str =
    include_str!("../../../../src/node115-vault-weight-update/tests/extra_term_vectors.tsv");

fn store<const N: usize>(
    text: &str,
    layout: u8,
    decode: impl Fn(&[u64]) -> [u64; N],
) -> AmountStore<N> {
    let mut entries = Vec::new();
    if text != "-" {
        for entry in text.split(',') {
            let fields: Vec<u64> = entry.split(':').map(|s| s.parse().unwrap()).collect();
            entries.push((fields[0], decode(&fields[1..])));
        }
    }
    entries.sort_unstable_by_key(|row| row.0);
    if layout != 0 {
        let mut ring = std::collections::VecDeque::with_capacity(entries.len());
        if layout == 2 && entries.len() > 1 {
            for _ in 0..ring.capacity() - 1 {
                ring.push_back((0, [0; N]));
                ring.pop_front();
            }
        }
        ring.extend(entries);
        if layout == 2 && ring.len() > 1 {
            assert!(!ring.as_slices().1.is_empty(), "must exercise physical wrap");
        }
        AmountStore::Ring(ring)
    } else {
        AmountStore::Tree(entries.into_iter().collect())
    }
}

#[test]
fn interpreted_conversion_for_each_pair_of_store_layouts() {
    let mut comparisons = 0;
    for line in INPUT.lines().filter(|s| s.starts_with("bole\t")) {
        let fields: Vec<_> = line.split('\t').collect();
        let [_, case, factors, tokens, key, side, result] = fields[..] else {
            panic!("bad fixture {line}");
        };
        let expected = match result.split_once(':').unwrap() {
            ("err", "9") => Err(ConversionError::MissingReserve),
            ("err", "3") => Err(ConversionError::Overflow),
            ("ok", n) => Ok(n.parse().unwrap()),
            _ => panic!("bad outcome {result}"),
        };
        for reserve_ring in 0..3 {
            let reserves = store(factors, reserve_ring, |indices| {
                let mut row = [0x5a5a_5a5a_5a5a_5a5a; 22];
                row[11] = indices[0];
                row[15] = indices[1];
                row
            });
            for user_ring in 0..3 {
                let user = store(tokens, user_ring, |v| v.try_into().unwrap());
                let actual = convert(&user, key.parse().unwrap(), side == "1", &reserves);
                assert_eq!(actual, expected, "{case} rings {reserve_ring}/{user_ring}");
                comparisons += 1;
            }
        }
    }
    assert_eq!(comparisons, 6849);
}
