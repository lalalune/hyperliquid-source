// RE-008 #115. See member-linked-threshold for the SSE2 operand replay.
#[allow(dead_code)] // The standalone probe also has a binary entry point.
#[path = "../member_map.rs"]
mod probe;

use node115_stake_count_gate::evaluate;
use std::collections::{BTreeMap, BTreeSet};

fn compare(n: u8, m: u8, bits: u64, expected: bool) {
    let key = |i| {
        let mut k = [0x80; 20];
        k[19] = i;
        k
    };
    let members: BTreeSet<_> = (0..n).map(key).collect();
    // The extra key differs only in byte 20. Repeat the first key as well.
    let mut keys: Vec<_> = (0..m).map(key).collect();
    keys.extend([key(255), key(0)]);
    let selected: BTreeMap<_, _> = keys.iter().map(|&k| (k, ())).collect();
    let fraction = f64::from_bits(bits);
    let weights = BTreeMap::from([(key(0), 1)]);
    assert_eq!(
        probe::member_count(&fraction, &&members, &selected),
        expected
    );
    assert_eq!(
        evaluate(&[key(0)], &keys, &weights, fraction, &members),
        expected
    );
}

#[test]
fn rounded_product_can_accept_the_rounded_ratio() {
    // 0x2738c55 multiplies before the ordered strict comparison.
    compare(22, 15, 0x3fe5_d174_5d17_45d0, true);
    compare(22, 15, 0x3fe5_d174_5d17_45d1, true);
    compare(22, 15, 0x3fe5_d174_5d17_45d2, false);
}
