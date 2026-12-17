#[path = "../flat.rs"]
mod flat;
use flat::flat_writebacks;
use node115_vault_redistribution::reweight_value;

#[test]
fn empty_and_invalid_metadata() {
    assert_eq!(
        flat_writebacks(&[], usize::MAX, 0, 1, 0).unwrap().count(),
        0
    );
    assert!(flat_writebacks(&[], 0, 1, 1, 0).is_none());
    let slots = [[0; 32]; 3];
    assert!(flat_writebacks(&slots, 3, 1, 1, 0).is_none());
    assert!(flat_writebacks(&slots, 2, 4, 1, 0).is_none());
}

#[test]
fn wrapped_partial_walk_includes_zero_writes() {
    let slots = [1e-7_f64.next_down(), 999.0, 1e-7].map(|n| {
        let mut slot = [0xff; 32];
        slot[19] = n.to_bits() as u8;
        slot[24..].copy_from_slice(&n.to_le_bytes());
        slot
    });
    let mut writes = flat_writebacks(&slots, 2, 2, 3_000_000, -1_000_000).unwrap();
    let (key, value) = writes.next().unwrap();
    assert_eq!(key[19], 0x48);
    assert_eq!(value, 5e-8);
    let (key, value) = writes.next().unwrap();
    assert_eq!(key[19], 0x47);
    assert_eq!(value.to_bits(), 0);
    assert!(writes.next().is_none());
}

#[test]
fn staged_rows_agree_with_scalar_api() {
    for (prior, delta) in [(3_000_001_i64, -1_000_000), (i64::MAX, 1), (-1, 2)] {
        let mut rows = [[0; 32]; 2];
        for (i, row) in rows.iter_mut().enumerate() {
            row[0] = i as u8;
            let mut numerator = 0.375 * (prior as f64 / 1e6);
            if i == 1 {
                numerator += delta as f64 / 1e6;
            }
            row[24..].copy_from_slice(&numerator.to_le_bytes());
        }
        for (key, value) in flat_writebacks(&rows, 1, 2, prior, delta).unwrap() {
            let scalar = reweight_value(prior, delta, 0.375, key[0] == 1);
            assert_eq!(value.to_bits(), scalar.to_bits());
        }
    }
}
