use evm::address_reads::{
    vault_account::AccountRows, vault_lockup::SnapshotError, vault_valuation::MarginBook,
};
use std::collections::{BTreeMap, VecDeque};

fn run(words: [u64; 4], memory: &BTreeMap<u64, &[u8]>) -> Result<i64, SnapshotError> {
    let mut user = [0xaa; 80];
    for (chunk, w) in user[24..].chunks_exact_mut(8).zip(words) {
        chunk.copy_from_slice(&w.to_le_bytes())
    }
    let mut reserve = [0; 184];
    reserve[128..136].copy_from_slice(&100_000_000_000_000u64.to_le_bytes());
    MarginBook {
        accounts: &[],
        prices: &[],
    }
    .vault_amount_from_positions(
        &[0xaa; 20],
        &[],
        &AccountRows::Deque(&VecDeque::from([user])),
        &AccountRows::Deque(&VecDeque::from([reserve])),
        memory,
    )
}
#[test]
fn every_ring_split() {
    for cap in 1..=12usize {
        for head in 0..cap {
            for len in 1..=cap {
                let mut data = vec![0xcc; 40 * cap];
                for i in 0..len {
                    let start = 40 * ((head + i) % cap);
                    data[start..start + 8].copy_from_slice(&(i as u64).to_le_bytes());
                    data[start + 32..start + 40]
                        .copy_from_slice(&(100 * (1 + head as u64)).to_le_bytes());
                }
                let words = [cap as u64, 77, head as u64, len as u64];
                assert_eq!(
                    run(words, &BTreeMap::from([(77, &data[..])])),
                    Ok(1 + head as i64)
                );
                data[head * 40] = 1;
                if len == 1 {
                    assert_eq!(run(words, &BTreeMap::from([(77, &data[..])])), Ok(0));
                }
            }
        }
    }
}
#[test]
fn tree_height_and_root() {
    let mut root = [0; 0x1d0];
    root[0x1c2] = 1;
    root[0x168] = 9;
    root[0x1c8] = 2;
    let mut leaf = [0; 0x1c8];
    leaf[0x1c2] = 1;
    leaf[24] = 200;
    let mem = BTreeMap::from([(1, &root[..]), (2, &leaf[..])]);
    for (id, h, result) in [(0, 1, 0), (1, 0, 0), (1, 1, 2), (2, 0, 2)] {
        assert_eq!(run([1 << 63, id, h, u64::MAX], &mem), Ok(result));
    }
}
#[test]
fn empty_and_invalid_storage() {
    let mem = BTreeMap::from([(4, &[0; 39][..])]);
    assert_eq!(run([0, 8, 0, 0], &mem), Ok(0));
    for words in [
        [1, 4, 0, 1],
        [1, 5, 0, 1],
        [0, 4, 0, 1],
        [1, 4, 1, 1],
        [1, 4, 0, 2],
        [u64::MAX, 4, 0, 1],
    ] {
        assert!(run(words, &mem).is_err());
    }
    assert_eq!(
        run([1 << 63, 3, 0, 0], &mem),
        Err(SnapshotError::InvalidNode(3))
    );
}
