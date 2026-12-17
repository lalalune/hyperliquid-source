//! Value model of node #115's stable insertion leaf over 40-byte records.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

pub const RECORD_BYTES: usize = 40;

/// A convenient host view: unsigned key followed by the remaining 32 bytes.
/// Original source type and ABI name are unresolved.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record {
    pub key: u64,
    pub payload: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvalidPrefix {
    Zero,
    PastEnd,
}

/// Stably insertion-sorts records from `sorted_prefix` to the end.
///
/// The prefix length is one-based in the same sense as the target argument:
/// valid values satisfy `1 <= sorted_prefix <= records.len()`. The target
/// traps with UD2 outside that range; `InvalidPrefix` is a safe host result,
/// not a recovered native error. The caller's prefix is not validated or
/// repaired. If it is already sorted, the entire slice is sorted on return.
pub fn sort_suffix(records: &mut [Record], sorted_prefix: usize) -> Result<(), InvalidPrefix> {
    if sorted_prefix == 0 {
        return Err(InvalidPrefix::Zero);
    }
    if sorted_prefix > records.len() {
        return Err(InvalidPrefix::PastEnd);
    }

    insert_suffix(records, sorted_prefix, |record| record.key);
    Ok(())
}

fn insert_suffix<T: Copy>(records: &mut [T], sorted_prefix: usize, key: impl Fn(&T) -> u64) {
    for index in sorted_prefix..records.len() {
        let current = records[index];
        let mut hole = index;
        while hole > 0 && key(&current) < key(&records[hole - 1]) {
            records[hole] = records[hole - 1];
            hole -= 1;
        }
        records[hole] = current;
    }
}

/// Model the short path at #115 0x23fe754 through the join at 0x23fe861.
/// Input is initialized record storage with little-endian keys. The returned
/// prefix contains just the payloads in stable key order. At 21 or more rows
/// the caller dispatches elsewhere, so return None without changing storage.
/// Allocation adjustments after packing are outside this slice operation.
pub fn pack_small(records: &mut [[u8; RECORD_BYTES]]) -> Option<&mut [[u8; 32]]> {
    let len = records.len();
    if len >= 21 {
        return None;
    }
    if len >= 2 {
        insert_suffix(records, 1, |row| {
            u64::from_le_bytes(row[..8].try_into().unwrap())
        });
    }

    let bytes = records.as_flattened_mut();
    for i in 0..len {
        // The first three source/destination pairs overlap. Copy forward
        // by record so that unread records remain intact.
        let start = i * RECORD_BYTES + 8;
        bytes.copy_within(start..start + 32, i * 32);
    }
    Some(bytes[..len * 32].as_chunks_mut::<32>().0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn records(keys: &[u64]) -> Vec<Record> {
        keys.iter()
            .enumerate()
            .map(|(id, key)| Record {
                key: *key,
                payload: [id as u8; 32],
            })
            .collect()
    }

    fn ids(records: &[Record]) -> Vec<u8> {
        records.iter().map(|record| record.payload[0]).collect()
    }

    #[test]
    fn reproduces_target_grounded_order_vectors() {
        // Vectors and expected order are from the target-bound packet's records.json.
        let cases: &[(&[u64], usize, &[u8])] = &[
            (&[9], 1, &[0]),
            (&[0, 1, u64::MAX], 1, &[0, 1, 2]),
            (&[u64::MAX, 2, 1, 0], 1, &[3, 2, 1, 0]),
            (&[7, 7, 2, 7, 2], 1, &[2, 4, 0, 1, 3]),
            (&[u64::MAX, 0, 1 << 63, (1 << 63) - 1], 1, &[1, 3, 2, 0]),
            (&[1, 5, 9, 0, 5], 3, &[3, 0, 1, 4, 2]),
            (&[9, 1, 5], 2, &[0, 1, 2]),
            (&[3, 4, 1], 2, &[2, 0, 1]),
            (&[9, 1, 5], 3, &[0, 1, 2]),
        ];

        for (keys, prefix, expected_ids) in cases {
            let mut rows = records(keys);
            sort_suffix(&mut rows, *prefix).unwrap();
            assert_eq!(ids(&rows), *expected_ids, "keys={keys:?}, prefix={prefix}");
        }
    }

    #[test]
    fn preserves_full_payload_and_equal_key_order() {
        let mut rows = records(&[5, 5, 1, 5, 1]);
        let before = rows.clone();
        sort_suffix(&mut rows, 1).unwrap();
        assert_eq!(rows.iter().filter(|row| row.key == 5).count(), 3);
        assert_eq!(ids(&rows), [2, 4, 0, 1, 3]);
        for record in &rows {
            let id = record.payload[0] as usize;
            assert_eq!(*record, before[id]);
        }
    }

    #[test]
    fn target_guard_boundaries_are_reported_without_mutation() {
        let mut empty = [];
        assert_eq!(sort_suffix(&mut empty, 0), Err(InvalidPrefix::Zero));
        assert_eq!(sort_suffix(&mut empty, 1), Err(InvalidPrefix::PastEnd));

        let mut one = records(&[1]);
        let before = one.clone();
        assert_eq!(sort_suffix(&mut one, 0), Err(InvalidPrefix::Zero));
        assert_eq!(sort_suffix(&mut one, 2), Err(InvalidPrefix::PastEnd));
        assert_eq!(
            sort_suffix(&mut one, usize::MAX),
            Err(InvalidPrefix::PastEnd)
        );
        assert_eq!(one, before);
    }

    #[test]
    fn caller_packs_every_short_length_and_leaves_large_path_to_caller() {
        for n in 0..=21 {
            let mut rows: Vec<[u8; RECORD_BYTES]> = (0..n)
                .map(|id| {
                    let key = [u64::MAX, 256, 1, 1 << 63, 0][id % 5];
                    let mut row = [0; RECORD_BYTES];
                    row[..8].copy_from_slice(&key.to_le_bytes());
                    for (lane, byte) in row[8..].iter_mut().enumerate() {
                        *byte = (lane + 37 * id) as u8;
                    }
                    row
                })
                .collect();
            let mut expected = rows.clone();
            if n == 21 {
                assert!(pack_small(&mut rows).is_none());
                assert_eq!(rows, expected);
                continue;
            }

            expected.sort_by_key(|row| u64::from_le_bytes(row[..8].try_into().unwrap()));
            let packed = pack_small(&mut rows).unwrap();
            assert_eq!(packed.len(), n);
            for (actual, original) in packed.iter().zip(&expected) {
                assert_eq!(actual, &original[8..], "length {n}");
            }
            // Stores stop at byte 32*n of the sorted array.
            assert_eq!(
                &rows.as_flattened()[32 * n..],
                &expected.as_flattened()[32 * n..]
            );
        }
    }

    #[test]
    fn record_host_view_is_forty_bytes() {
        assert_eq!(core::mem::size_of::<Record>(), RECORD_BYTES);
        assert_eq!(core::mem::offset_of!(Record, payload), 8);
    }
}
