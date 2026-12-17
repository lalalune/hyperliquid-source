// SPDX-License-Identifier: MIT
// Typed projection of the range consumer's row; payload words remain opaque.
use std::collections::VecDeque;
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Row { pub key: u64, pub opaque: [u64; 2] }

/// Requires monotonically nondecreasing unsigned keys in logical queue order.
#[no_mangle]
pub fn inclusive_end(rows: &VecDeque<Row>, endpoint: &u64) -> usize {
    rows.partition_point(|row| row.key <= *endpoint)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_split_and_unsigned_boundary() {
        assert_eq!(std::mem::size_of::<Row>(), 24);
        let values = [0, 0, 1, 250, 251, 65535, 65536, 1u64 << 32,
                      (1u64 << 63) - 1, 1u64 << 63, u64::MAX, u64::MAX];
        let mut cases = 0;
        for capacity in 1..=16 {
            for head in 0..capacity {
                for len in 0..=capacity.min(values.len()) {
                    let mut rows = VecDeque::with_capacity(capacity);
                    assert_eq!(rows.capacity(), capacity);
                    for _ in 0..head { rows.push_back(Row {key: 0, opaque: [0, 0]}); rows.pop_front(); }
                    for (i, &key) in values[..len].iter().enumerate() {
                        rows.push_back(Row {key, opaque: [!key, i as u64]});
                    }
                    assert_eq!(rows.as_slices().0.len(), len.min(capacity-head));
                    for endpoint in values.into_iter().chain([2, 249, 252, u64::MAX-1]) {
                        let expected = values[..len].iter().take_while(|&&k| k <= endpoint).count();
                        assert_eq!(inclusive_end(&rows, &endpoint), expected);
                        // Payload corruption must not influence the key-only search.
                        for row in &mut rows { row.opaque = [u64::MAX, 0]; }
                        assert_eq!(inclusive_end(&rows, &endpoint), expected);
                        cases += 1;
                    }
                }
            }
        }
        println!("{cases} inclusive endpoint/split cases; opaque payload invariance passed");
    }
    #[test]
    fn duplicate_run_across_wrap() {
        let mut rows = VecDeque::with_capacity(8);
        for _ in 0..6 { rows.push_back(Row {key: 0, opaque: [0;2]}); rows.pop_front(); }
        for key in [0, 7, 7, 7, 7, u64::MAX] { rows.push_back(Row {key, opaque: [0;2]}); }
        assert_eq!(rows.as_slices().0.len(), 2);
        assert_eq!(inclusive_end(&rows, &7), 5);
        assert_eq!(inclusive_end(&rows, &6), 1);
        assert_eq!(inclusive_end(&rows, &u64::MAX), 6);
    }
}
