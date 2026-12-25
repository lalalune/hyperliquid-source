#[path = "../ring.rs"]
mod ring;
use node115_claim_rewards::{Fault, Metadata};
use ring::claim_ring;

const META: Metadata = Metadata {
    decimals: 0,
    width: 0,
};
const FLOOR: u64 = 100_000_000;

#[test]
fn physical_order_and_write_set() {
    for capacity in 1..=12 {
        for head in 0..capacity {
            for len in 0..=capacity {
                let mut slots: Vec<_> = (0..capacity as u64)
                    .map(|i| [i, 11, FLOOR + i, 17, 22, 33, 44])
                    .collect();
                let mut expected = slots.clone();
                let mut claims = Vec::new();
                for n in 0..len {
                    let index = (head + n) % capacity;
                    let row = &mut expected[index];
                    claims.push((index as u64, FLOOR + index as u64));
                    row[2] = 0;
                    row[3] += FLOOR + index as u64;
                }
                let out = claim_ring(&mut slots, head, len, &[META; 12])
                    .unwrap()
                    .unwrap();
                assert_eq!(out.claims, claims);
                assert_eq!(out.status, if len == 0 { 0xaa } else { 0x1a2 });
                assert_eq!(slots, expected);
            }
        }
    }
}

#[test]
fn fault_across_wrap_retains_only_earlier_payments() {
    let mut slots = [
        [9, 1, 0, 0, 4, 5, 6],
        [8, 1, 1, 0, 4, 5, 6],
        [2, 1, FLOOR, 0, 4, 5, 6],
        [1, 1, FLOOR - 1, 0, 4, 5, 6],
        [0, 1, FLOOR, u64::MAX - 1, 4, 5, 6],
    ];
    let mut expected = slots;
    expected[4] = [0, 1, 0, u64::MAX, 4, 5, 6];
    assert_eq!(
        claim_ring(&mut slots, 3, 5, &[META; 3]),
        Some(Err(Fault::MissingMetadata))
    );
    assert_eq!(slots, expected);
    assert_eq!(
        claim_ring(&mut slots, 3, 3, &[META; 3])
            .unwrap()
            .unwrap()
            .status,
        0xab
    );
}

#[test]
fn reject_bad_ranges_before_writes() {
    let mut slots = [[0, 1, FLOOR, 3, 4, 5, 6]];
    let before = slots;
    assert_eq!(claim_ring(&mut slots, 1, 1, &[META]), None);
    assert_eq!(claim_ring(&mut slots, 0, usize::MAX, &[META]), None);
    assert_eq!(slots, before);
    assert_eq!(
        claim_ring(&mut [], usize::MAX, 0, &[])
            .unwrap()
            .unwrap()
            .status,
        0xaa
    );
}
