//! Sorted map rows in the RPC stores, separate from the FIFO retention queue.
//! Only the key is interpreted. The trailing words stand for opaque storage,
//! with no claim about native pointer validity or destruction.
use super::Key;
use std::collections::VecDeque;

#[repr(C)]
pub struct Row<V> {
    pub key: Key,
    pub value: V,
}

pub type TransactionRow = Row<usize>;
pub type BlockRow = Row<[u64; 47]>;

/// Search unique keys in ascending byte order. A miss gives the insertion rank.
pub fn transaction_index(rows: &VecDeque<TransactionRow>, key: &Key) -> Result<usize, usize> {
    rows.binary_search_by(|row| row.key.cmp(key))
}

/// As for transactions, ranks count from the logical front, even across a wrap.
pub fn block_index(rows: &VecDeque<BlockRow>, key: &Key) -> Result<usize, usize> {
    rows.binary_search_by(|row| row.key.cmp(key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::offset_of;

    #[test]
    fn native_strides_and_wrapped_ranks() {
        assert_eq!(size_of::<TransactionRow>(), 40);
        assert_eq!(size_of::<BlockRow>(), 408);
        assert_eq!(offset_of!(TransactionRow, value), 32);
        assert_eq!(offset_of!(BlockRow, value), 32);
        for len in 0..=8 {
            for split in 0..8 {
                let mut tx = VecDeque::with_capacity(8);
                let mut blocks = VecDeque::with_capacity(8);
                for _ in 0..split {
                    tx.push_back(Row {
                        key: [0; 32],
                        value: 0,
                    });
                    blocks.push_back(Row {
                        key: [0; 32],
                        value: [0; 47],
                    });
                }
                for _ in 0..split {
                    tx.pop_front();
                    blocks.pop_front();
                }
                for i in 0..len {
                    let mut key = [0xff; 32];
                    key[31] = 2 * i + 1;
                    tx.push_back(Row {
                        key,
                        value: usize::MAX - i as usize,
                    });
                    blocks.push_back(Row {
                        key,
                        value: [u64::MAX - i as u64; 47],
                    });
                }
                assert_eq!(
                    tx.as_slices().1.len(),
                    (len as usize + split).saturating_sub(8)
                );
                for last in 0..=17 {
                    let mut key = [0xff; 32];
                    key[31] = last;
                    let rank = usize::from(last / 2).min(len as usize);
                    let expected = if last % 2 == 1 && last < 2 * len {
                        Ok(rank)
                    } else {
                        Err(rank)
                    };
                    assert_eq!(transaction_index(&tx, &key), expected);
                    assert_eq!(block_index(&blocks, &key), expected);
                    key[0] = 0x7f;
                    assert_eq!(transaction_index(&tx, &key), Err(0));
                    assert_eq!(block_index(&blocks, &key), Err(0));
                }
            }
        }
    }
}
