use node115_certificate_caller::{TimeoutRow, timeout_local_bridge};
use node115_nested_certificate_decision::{
    recover::Secp256k1,
    stake::{StakeMap, StakeSet},
};

struct RejectCurve;
impl Secp256k1 for RejectCurve {
    fn recover(&self, _: &[u8; 32], _: &[u8; 32], _: u8, _: &[u8; 32]) -> Option<[u8; 64]> {
        None
    }
}

#[test]
fn fold_spans_does_not_overflow_when_base_is_near_u64_max() {
    let key = [0x11; 20];
    let set = StakeSet {
        stakes: StakeMap::tree([(key, 1)]),
        validators: [key].into(),
        validator_count: 1,
    };
    let rows = [
        TimeoutRow {
            key,
            value: 1,
            signature: [0u8; 65],
        },
        TimeoutRow {
            key,
            value: 2,
            signature: [0u8; 65],
        },
    ];
    let mut seen = Vec::new();
    let mut bridge = timeout_local_bridge(&RejectCurve, 1, |addr, count| {
        seen.push((addr, count));
        [0x55; 72]
    });

    // base + 104 * half overflows u64: must fall back to folding directly at (base, rows.len())
    // without panicking or fabricating a wrapped child virtual address.
    let base = u64::MAX - 50;
    let out = bridge(&set, [0, 0], 1, base, &rows);
    drop(bridge);
    assert_eq!(out[0], 9);
    assert_eq!(seen, vec![(base, 2)]);
}
