mod nonce;
use node115_transient_rollback_branches::rehash::{
    Guard,
    reserve::{frame::*, *},
};
use nonce::{NonceAccount, revert_with_nonce};
use std::io::{self, BufRead};

fn bytes<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

fn main() {
    let mut count = 0;
    let mut failed = 0;
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mut next = || fields.next().unwrap();
        let address = bytes(next());
        let mut account = NonceAccount {
            account: Account {
                address,
                flags: next().parse().unwrap(),
                balance: [123; 4],
            },
            nonce: next().parse().unwrap(),
        };
        let flags: u8 = next().parse().unwrap();
        let nonce: u64 = next().parse().unwrap();
        let missing = next();
        let spec = next().parse().unwrap();
        let cutoff = next().parse().unwrap();
        let rows: Vec<[u8; 88]> = fields.map(bytes).collect();
        let mut journal = JournalImage {
            records: &rows,
            length: rows.len(),
            spec,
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
            inner: Default::default(),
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
        let mut decoy = NonceAccount {
            account: Account {
                address: [0xa7; 20],
                flags: 255,
                balance: [1; 4],
            },
            nonce: 77,
        };
        let mut accounts = [decoy, account];
        let result = journal.revert(
            cutoff,
            &mut ctx,
            &mut state,
            |_, _| None,
            |_| panic!(),
            |row, modern| revert_with_nonce(&mut accounts, row, modern),
        );
        if missing == "-" {
            assert!(result.is_ok());
        } else {
            failed += 1;
            assert!(
                matches!(result,Err(RevertError::Other(AccountFault::Missing(key))) if key==bytes::<20>(missing))
            );
        }
        [decoy, account] = accounts;
        assert_eq!(journal.length, cutoff.min(rows.len()));
        assert_eq!(
            (decoy.account.flags, decoy.nonce, decoy.account.balance),
            (255, 77, [1; 4])
        );
        assert_eq!(
            (
                account.account.flags,
                account.nonce,
                account.account.balance
            ),
            (flags, nonce, [123; 4]),
            "case {count}"
        );
        count += 1;
    }
    println!("Rust JournalImage::revert passed {count} suffixes including {failed} missing keys");
}
