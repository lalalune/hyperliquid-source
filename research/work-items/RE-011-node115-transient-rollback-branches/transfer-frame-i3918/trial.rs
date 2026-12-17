use model::rehash::{Guard, reserve::*};
use std::collections::BTreeMap;

fn image(control: usize, n: usize) -> Image<'static> {
    Image {
        control,
        rows: vec![[0xaa; 64]; n].leak(),
        guard: Guard {
            controls: vec![255; n + 16].leak(),
            items: 0,
            growth_left: 0,
        },
    }
}
use model::rehash::reserve::frame::*;
use std::cell::RefCell;
fn main() {
    let mut counts = [0; 4];
    for line in include_str!("cases").lines() {
        let mut w = line.split_whitespace().map(|x| x.parse::<u64>().unwrap());
        let [same, a, b, provider, code, result, fa, fb, rows] =
            std::array::from_fn(|_| w.next().unwrap());
        let mut word = || std::array::from_fn(|_| w.next().unwrap());
        let mut from = Account {
            address: [17; 20],
            balance: word(),
            flags: a as u8,
        };
        let mut to = Account {
            address: [17; 20],
            balance: word(),
            flags: b as u8,
        };
        if same == 0 {
            to.address[19] = 18;
        }
        let amount = word();
        let expected = [word(), word()];
        let mut storage = [[0xa5; 88]; 4];
        let prefix = [[8; 88]];
        let mut owner = CheckpointOwner {
            depth: 7,
            logs: &[],
            log_len: 0,
            secondary_len: 1,
            journal: JournalImage {
                records: &prefix,
                length: 1,
                spec: 3,
            },
        };
        let mut frame = owner.enter_frame().unwrap();
        let status = frame.transfer(&mut from, &mut to, amount, &mut storage);
        assert_eq!(
            status,
            match code {
                0 => Transfer::Insufficient,
                1 => Transfer::Overflow,
                3 => Transfer::Proceed,
                _ => panic!(),
            }
        );
        counts[code as usize] += 1;
        assert_eq!([from.balance, to.balance], expected);
        assert_eq!([from.flags as u64, to.flags as u64], [fa, fb]);
        let length = 1 + rows as usize;
        assert_eq!(frame.owner.journal.length, length);
        let records = frame.owner.journal.records;
        assert_eq!(records[0], prefix[0]);
        for row in &records[1..length] {
            let tag = w.next().unwrap() as u8;
            let end = w.next().unwrap() as u8;
            assert_eq!(row[0], tag);
            assert_eq!(&row[1..20], &[17; 19]);
            assert_eq!(row[20], end);
            if tag == 4 {
                assert_eq!(row[21..41], to.address);
                for (bytes, v) in row[48..80].chunks_exact(8).zip(amount) {
                    assert_eq!(bytes, v.to_le_bytes());
                }
            }
        }
        assert!(w.next().is_none());
        let mut state = RestoreState {
            seeds: AddressSeeds {
                table: 123,
                shared: 0xc0ac29b7c97c50dd,
            },
            table_address: 456,
            stack_address: 0x7fffaaaabbb0,
            tls_word: 0xfedcba9876543210,
            load_bias: 0x555500000000,
        };
        let mut ctx = TransientImages {
            outer: image(0x555500450150, 0),
            inner: BTreeMap::new(),
        };
        let seen = RefCell::new(Vec::new());
        macro_rules! undo {
            () => {
                Undo {
                    images: &mut ctx,
                    state: &mut state,
                    allocate: |_, _| None,
                    release: |_| panic!(),
                    drop_log: |_: LogDrop<'_>| -> Result<(), ()> { panic!() },
                    other: |row: &[u8; 88], spec: bool| {
                        assert!(spec);
                        seen.borrow_mut().push(*row);
                        Ok(())
                    },
                }
            };
        }
        let mut collected = false;
        match frame.finish_transfer(status, undo!()).unwrap() {
            Ok(open) => {
                assert_eq!(code, 3);
                let exit = open
                    .provider(
                        provider as u8,
                        |suffix| {
                            collected = true;
                            assert!(suffix.is_empty());
                            Ok([0, 8, 0])
                        },
                        undo!(),
                    )
                    .unwrap();
                assert_eq!(
                    exit,
                    if provider == 2 {
                        ProviderExit::Commit([0, 8, 0])
                    } else {
                        ProviderExit::Revert([0, 8, 0])
                    }
                );
            }
            Err(byte) => {
                assert_ne!(code, 3);
                assert_eq!(byte as u64, result);
            }
        }
        let commit = code == 3 && provider == 2;
        assert_eq!(collected, code == 3 && !commit);
        assert_eq!(owner.depth, 7);
        assert_eq!(owner.journal.length, if commit { length } else { 1 });
        let visits: Vec<_> = records[1..length]
            .iter()
            .rev()
            .copied()
            .filter(|_| !commit)
            .collect();
        assert_eq!(seen.into_inner(), visits);
    }
    println!("{counts:?}");
}
