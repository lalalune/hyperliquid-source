use evm::address_reads::{
    vault_account::AccountRows, vault_lending::lending_user, vault_lockup::SnapshotError,
    vault_spot::SpotEntry, vault_valuation::MarginBook,
};
use std::collections::{BTreeMap, VecDeque};

fn leaf(keys: &[u8]) -> Vec<u8> {
    let mut v = vec![0; 0x350];
    v[0x34e] = keys.len() as u8;
    for (i, &k) in keys.iter().enumerate() {
        v[0x270 + i * 20 + 19] = k;
        v[8 + i * 56 + 55] = k;
    }
    v
}
fn key(k: u8) -> [u8; 20] {
    let mut a = [0; 20];
    a[19] = k;
    a
}

#[test]
fn wrapped_deque_and_two_level_tree_agree() {
    let mut d = VecDeque::with_capacity(8);
    for _ in 0..6 {
        d.push_back([0; 80]);
    }
    for k in [1, 5, 9, 129, 255] {
        d.pop_front();
        let mut row = [0xee; 80];
        row[..20].copy_from_slice(&key(k));
        row[24..].fill(0);
        row[79] = k;
        d.push_back(row);
    }
    d.pop_front();
    assert!(!d.as_slices().1.is_empty());
    let mut root = leaf(&[5, 129]);
    for id in 2u64..=4 {
        root.extend(id.to_le_bytes());
    }
    let (a, b, c) = (leaf(&[1]), leaf(&[9]), leaf(&[255]));
    let nodes = BTreeMap::from([(1, &root[..]), (2, &a[..]), (3, &b[..]), (4, &c[..])]);
    let tree = AccountRows::Tree {
        root: 1,
        height: 1,
        nodes: &nodes,
    };
    for k in 0..=255 {
        let mut value = [0; 56];
        value[55] = k;
        let expected = [1, 5, 9, 129, 255].contains(&k).then_some(&value);
        for book in [&tree, &AccountRows::Deque(&d)] {
            assert_eq!(lending_user(book, &key(k)), Ok(expected));
        }
    }
}
#[test]
fn absent_user_skips_resolver_but_keeps_spot() {
    let mut b = [0; 32];
    b[8] = 199;
    let mut row = [0; 112];
    row[107] = 7;
    let spot = [SpotEntry {
        row: &row,
        balances: AccountRows::Deque(&VecDeque::from([b])),
    }];
    let margin = MarginBook {
        accounts: &[],
        prices: &[],
    };
    let mut p = [0; 40];
    p[32] = 101;
    let mut r = [0; 184];
    r[128..136].copy_from_slice(&100_000_000_000_000u64.to_le_bytes());
    let reserves = AccountRows::Deque(&VecDeque::from([r]));
    let positions = VecDeque::from([p]);
    let node = leaf(&[7]);
    let nodes = BTreeMap::from([(1, &node[..])]);
    let book = AccountRows::Tree {
        root: 1,
        height: 0,
        nodes: &nodes,
    };
    assert_eq!(
        margin.vault_amount_from_books(&key(7), &spot, &book, &reserves, |v| {
            assert_eq!(v[55], 7);
            Ok(AccountRows::Deque(&positions))
        }),
        Ok(3)
    );
    let empty = AccountRows::Deque(&VecDeque::new());
    assert_eq!(
        margin.vault_amount_from_books(&key(7), &spot, &empty, &reserves, |_| panic!()),
        Ok(1)
    );
    assert_eq!(
        margin.vault_amount_from_books(&key(7), &spot, &book, &reserves, |_| Err(
            SnapshotError::WrongStorage
        )),
        Err(SnapshotError::WrongStorage)
    );
}
#[test]
fn malformed_nodes_are_not_misses() {
    for node in [
        vec![0; 7],
        {
            let mut v = leaf(&[]);
            v[0x34e] = 12;
            v
        },
        leaf(&[8]),
        {
            let mut v = leaf(&[]);
            v.extend(1u64.to_le_bytes());
            v
        },
    ] {
        let nodes = BTreeMap::from([(1, &node[..])]);
        let book = AccountRows::Tree {
            root: 1,
            height: 1,
            nodes: &nodes,
        };
        assert_eq!(
            lending_user(&book, &key(1)),
            Err(SnapshotError::InvalidNode(1))
        );
    }
}
