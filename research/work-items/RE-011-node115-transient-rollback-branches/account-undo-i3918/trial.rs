use model::rehash::{
    Guard,
    reserve::{frame::*, *},
};
use std::collections::BTreeMap;

fn main() {
    let mut counts = [0usize; 4];
    for line in include_str!("cases").lines() {
        let mut values = line.split_whitespace().map(|v| v.parse::<u64>().unwrap());
        let [spec, key, flags, status, code, fa, fb] =
            std::array::from_fn(|_| values.next().unwrap() as u8);
        let mut word = || std::array::from_fn(|_| values.next().unwrap());
        let mut a = Account {
            address: [0; 20],
            balance: word(),
            flags,
        };
        let mut b = Account {
            address: [0; 20],
            balance: word(),
            flags: 0x80,
        };
        a.address[19] = key;
        b.address[19] = 7;
        let amount = word();
        let expected = [word(), word()];
        counts[code as usize] += 1;
        let mut rows = [[0xcc; 88]; 4];
        let mut owner = CheckpointOwner {
            depth: 0,
            logs: &[],
            log_len: 0,
            secondary_len: 0,
            journal: JournalImage {
                records: &[[0; 88]],
                length: 1,
                spec,
            },
        };
        let mut frame = owner.enter_frame().unwrap();
        let outcome = frame.transfer(&mut a, &mut b, amount, &mut rows);
        let mut ctx = TransientImages {
            outer: Image {
                control: 0,
                rows: &mut [],
                guard: Guard {
                    controls: &mut [255; 16],
                    items: 0,
                    growth_left: 0,
                },
            },
            inner: BTreeMap::new(),
        };
        let mut state = RestoreState {
            seeds: AddressSeeds {
                table: 0,
                shared: 0,
            },
            table_address: 0,
            stack_address: 0,
            tls_word: 0,
            load_bias: 0,
        };
        macro_rules! undo {
            () => {
                Undo {
                    images: &mut ctx,
                    state: &mut state,
                    allocate: |_, _| None,
                    release: |_| panic!(),
                    drop_log: |_: LogDrop<'_>| -> Result<(), AccountFault> { panic!() },
                    other: |r: &[u8; 88], modern| revert_account(&mut [&mut b, &mut a], r, modern),
                }
            };
        }
        match frame.finish_transfer(outcome, undo!()).unwrap() {
            Err(v) => assert_eq!(v, code * 30 + 18),
            Ok(open) => {
                assert_eq!(code, 3);
                open.provider(status, |_| Ok([0, 8, 0]), undo!()).unwrap();
            }
        }
        assert_eq!(owner.depth, 0);
        assert_eq!([a.balance, b.balance], expected);
        assert_eq!([a.flags, b.flags], [fa, fb]);
    }
    let mut r = [0; 88];
    r[0] = 2;
    r[20] = 3;
    assert_eq!(revert_account(&mut [], &r, true), Ok(()));
    for i in 1..=20 {
        r[i] ^= 1;
        assert!(matches!(
            revert_account(&mut [], &r, true),
            Err(AccountFault::Missing(_))
        ));
        r[i] ^= 1;
    }
    let mut a = Account {
        address: [0; 20],
        balance: [u64::MAX; 4],
        flags: 0xff,
    };
    let mut b = Account {
        address: [1; 20],
        balance: [0; 4],
        flags: 0,
    };
    r[0] = 4;
    r[20] = 0;
    r[21..41].fill(1);
    r[48] = 1;
    assert_eq!(
        revert_account(&mut [&mut b], &r, true),
        Err(AccountFault::Missing(a.address))
    );
    assert_eq!(b.balance, [0; 4]);
    assert_eq!(
        revert_account(&mut [&mut a], &r, true),
        Err(AccountFault::Missing(b.address))
    );
    assert_eq!(a.balance, [0; 4]);
    revert_account(&mut [&mut a, &mut b], &r, false).unwrap();
    assert_eq!(b.balance, [u64::MAX; 4]);
    assert_eq!(a.balance, [1, 0, 0, 0]);
    r[21..41].fill(0);
    revert_account(&mut [&mut a], &r, false).unwrap();
    assert_eq!(a.balance, [1, 0, 0, 0]);
    println!("outcomes {counts:?} exception, missing, wrapping and alias checks passed");
}
