use model::rehash::{
    Guard,
    reserve::{frame::*, *},
};
use std::collections::BTreeMap;
fn main() {
    let mut count = 0;
    for line in include_str!("cases").lines() {
        let mut v = line.split_whitespace().map(|w| w.parse::<u64>().unwrap());
        let [mode, lane, flags, expected, restore, cold, missing] =
            std::array::from_fn(|_| v.next().unwrap() as u8);
        let mut word = || std::array::from_fn(|_| v.next().unwrap());
        let mut a = Account {
            address: std::array::from_fn(|i| i as u8),
            balance: word(),
            flags,
        };
        let mut b = Account {
            address: a.address,
            balance: word(),
            flags: 0x27,
        };
        if lane < 20 {
            b.address[lane as usize] ^= 0x80;
        }
        let amount = word();
        let saved = word();
        let balances = [word(), word()];
        let mut rows = [[0xca; 88]; 4];
        rows[0][0] = 12;
        rows[1][0] = if cold != 0 { 0 } else { 12 };
        rows[1][1..21].copy_from_slice(&a.address);
        rows[2][0] = if restore != 0 { 3 } else { 0 };
        rows[2][1..21].copy_from_slice(&a.address);
        rows[3][0] = 1;
        rows[3][1] = mode;
        rows[3][2..22].copy_from_slice(&a.address);
        rows[3][22..42].copy_from_slice(&b.address);
        for i in 0..4 {
            let k = i * 8;
            rows[2][24 + k..32 + k].copy_from_slice(&saved[i].to_le_bytes());
            rows[3][48 + k..56 + k].copy_from_slice(&amount[i].to_le_bytes());
        }
        let mut journal = JournalImage {
            records: &rows,
            length: 4,
            spec: 3,
        };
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
        let result = journal.revert(
            1,
            &mut ctx,
            &mut state,
            |_, _| None,
            |_| panic!(),
            |row, modern| {
                if lane == 20 || missing != 0 {
                    revert_account(&mut [&mut a], row, modern)
                } else {
                    revert_account(&mut [&mut b, &mut a], row, modern)
                }
            },
        );
        if missing != 0 && lane != 20 {
            assert!(
                matches!(result,Err(RevertError::Other(AccountFault::Missing(key))) if key==b.address)
            );
        } else {
            assert!(result.is_ok());
        }
        assert_eq!(journal.length, 1);
        assert_eq!([a.flags, b.flags], [expected, 0x27]);
        assert_eq!([a.balance, b.balance], balances);
        count += 1;
    }
    println!("reverse suffixes passed {count}");
}
