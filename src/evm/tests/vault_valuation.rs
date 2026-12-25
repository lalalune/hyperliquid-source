use evm::address_reads::{
    vault_account::AccountRows,
    vault_lockup::SnapshotError,
    vault_valuation::{MarginBook, MarginEntry},
};
use std::collections::{BTreeMap, VecDeque};

#[test]
fn all_key_bytes_and_lazy_miss() {
    let mut row = [0xff; 152];
    row[128..148].fill(4);
    row[72..80].copy_from_slice(&(-21i64).to_le_bytes());
    let mut pos = [0; 72];
    pos[12] = 2;
    pos[24] = 3;
    let mut price = [0; 96];
    price[32] = 5;
    let entries = [MarginEntry {
        row: &row,
        positions: &[pos],
    }];
    let book = MarginBook {
        accounts: &entries,
        prices: &[price],
    };
    assert_eq!(book.summary(&[4; 20]), (-6, 7, 15, -21));
    for i in 0..20 {
        let mut key = [4; 20];
        key[i] ^= 1;
        assert_eq!(
            MarginBook {
                accounts: &entries,
                prices: &[]
            }
            .summary(&key),
            (0, 0, 0, 0)
        );
    }
}
#[test]
fn spot_and_lending_survive_margin_miss() {
    let mut rows = [[0; 152]; 2];
    rows[0][128..148].fill(1);
    rows[1][147] = 7;
    rows[1][72..80].copy_from_slice(&(-4i64).to_le_bytes());
    let mut pos = [0; 72];
    pos[12] = 3;
    pos[24] = 2;
    let mut price = [0; 96];
    price[32] = 11;
    let entries = [
        MarginEntry {
            row: &rows[0],
            positions: &[],
        },
        MarginEntry {
            row: &rows[1],
            positions: &[pos],
        },
    ];
    let book = MarginBook {
        accounts: &entries,
        prices: &[price],
    };
    let mut b = [0; 32];
    b[8] = 99;
    let mut p = [0; 40];
    p[32] = 201;
    let mut r = [0; 184];
    r[128..136].copy_from_slice(&100_000_000_000_000u64.to_le_bytes());
    let balances = AccountRows::Deque(&VecDeque::from([b]));
    let positions = AccountRows::Deque(&VecDeque::from([p]));
    let reserves = AccountRows::Deque(&VecDeque::from([r]));
    let mut key = [0; 20];
    key[19] = 7;
    assert_eq!(
        book.vault_amount(&key, &balances, &positions, &reserves),
        Ok(21)
    );
    key[19] = 8;
    assert_eq!(
        book.vault_amount(&key, &balances, &positions, &reserves),
        Ok(3)
    );
    let broken = AccountRows::Tree {
        root: 7,
        height: 0,
        nodes: &BTreeMap::new(),
    };
    assert_eq!(
        book.vault_amount(&key, &balances, &positions, &broken),
        Err(SnapshotError::InvalidNode(7))
    );
}
