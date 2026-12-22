fn row(id: u8, amount: u64) -> Withdrawal {
    Withdrawal {
        user: [id; 20],
        amount,
    }
}

#[test]
fn both_storage_modes() {
    for tree in [false, true] {
        let mut accounts = if tree {
            L1Map::Large(Default::default())
        } else {
            L1Map::Small(Default::default())
        };
        for id in 1..=50 {
            accounts.entry([id; 20]).or_insert(Account {
                balance: if id == 50 { u64::MAX } else { 7 },
                other: [11, 23],
            });
        }
        assert!(settle(vec![], &mut accounts).is_empty());
        let requests = vec![
            row(0, 0),
            row(1, 8),
            row(1, 3),
            row(50, u64::MAX),
            row(1, 5),
            row(1, 4),
            row(1, 0),
            row(50, 1),
            row(51, 1),
        ];
        let allocation = requests.as_ptr();
        let capacity = requests.capacity();
        let paid = settle(requests, &mut accounts);
        assert_eq!(paid, [row(1, 3), row(50, u64::MAX), row(1, 4), row(1, 0)]);
        if !cfg!(debug_assertions) {
            assert_eq!(paid.as_ptr(), allocation);
            assert_eq!(paid.capacity(), capacity);
        }
        for id in 1..=50 {
            let a = accounts.get_mut(&[id; 20]).unwrap();
            assert_eq!(a.balance, if id == 1 || id == 50 { 0 } else { 7 });
            assert_eq!(a.other, [11, 23]);
        }
        assert!(accounts.get_mut(&[0; 20]).is_none());
        assert!(accounts.get_mut(&[51; 20]).is_none());
    }
}
