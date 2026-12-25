extern crate risk;
use risk::{guarded_accounts, producer::Balances, storage::Storage};
use std::collections::{BTreeMap, VecDeque};

fn user(id: u64) -> [u8; 20] {
    let mut result = [0; 20];
    result[0] = b'2';
    result[12..].copy_from_slice(&id.to_be_bytes());
    result
}

fn hex(key: &[u8; 20]) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    for (first, second) in [(1, 7), (7, 1), (7, 7), (u64::MAX, 9)] {
        let mut records = [[0; 20]; 2];
        records[0][3] = first;
        records[1][3] = second;
        records[1][19] = 1;
        for n in 0..=20 {
            for span in [3, 20] {
                let entries: Vec<_> = (0..n)
                    .map(|j| {
                        let value = [u64::MAX, 7, 0, 13, 3][j % 5];
                        let token = if j % 7 == 4 { 0 } else { first as usize };
                        let row = (token, [value, 88, 99]);
                        (VecDeque::from([row]), BTreeMap::from([row]))
                    })
                    .collect();
                let accounts = entries.iter().enumerate().map(|(j, (ring, tree))| {
                    let key = match j {
                        0 => first,
                        1 => second,
                        _ => 100 + ((n - j) % span) as u64,
                    };
                    (
                        user(key),
                        if j % 2 == 0 {
                            Balances::Ring(ring)
                        } else {
                            Balances::Tree(tree)
                        },
                    )
                });
                let mut reports = 0;
                let storage = guarded_accounts(
                    &[[0; 15]],
                    &records,
                    0,
                    1,
                    accounts,
                    |v| {
                        assert_eq!(v, 0);
                        reports += 1;
                    },
                    |key, token, amount| {
                        print!("{first} {second} {n} {span} {} {token} {amount}", hex(key));
                        Ok(0)
                    },
                )
                .unwrap();
                print!(" {reports}");
                let Storage::Ring(rows) = storage else {
                    panic!()
                };
                for row in rows {
                    print!(" {}={},{}", hex(&row.key), row.value[0], row.value[1]);
                }
                println!();
            }
        }
    }
}
