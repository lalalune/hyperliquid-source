use spot::{indexed::*, *};
use std::io::stdin;

fn bytes<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

fn empty<const N: usize>() -> LinkTable<'static, N> {
    LinkTable {
        rows: &[],
        controls: &[],
        buckets: &[],
        seeds: [0; 2],
    }
}

fn main() {
    let mut totals = [0; 3];
    for line in stdin().lines() {
        let line = line.unwrap();
        let f: Vec<_> = line.split_whitespace().collect();
        let key = f[0].parse::<u64>().unwrap();
        let account = bytes(f[1]);
        let clock = bytes(f[2]);
        let one = (f[3] != "-").then(|| (key, bytes::<88>(f[3])));
        let two = (f[4] != "-").then(|| (key, bytes::<104>(f[4])));
        let route = f[5].parse::<usize>().unwrap();
        let expected = bytes::<192>(f[8]);
        totals[route] += 1;
        for invalid in [false, true] {
            let mut first = SideOneAccounts::Ring(
                [(account, SideOneStore::Ring(one.into_iter().collect()))].into(),
            );
            let mut second = SideTwoAccounts::Ring(
                [(account, SideTwoStore::Ring(two.into_iter().collect()))].into(),
            );
            let mut journal = Vec::new();
            let pairs = [[3, 4]; 10];
            let tokens = [Decimals {
                field_48: 2,
                field_49: 8,
            }; 8];
            let result = second.journal_terminal_signal(
                &mut first,
                account,
                key,
                clock,
                &pairs[..if invalid { 7 } else { 10 }],
                &tokens,
                (&empty(), &empty()),
                &mut journal,
            );
            let SideOneAccounts::Ring(a) = first else {
                panic!()
            };
            let SideTwoAccounts::Ring(b) = second else {
                panic!()
            };
            assert_eq!(a.len(), f[6].parse::<usize>().unwrap());
            assert_eq!(b.len(), f[7].parse::<usize>().unwrap(), "outer count");
            if let Some((id, SideTwoStore::Ring(rows))) = b.front() {
                assert_eq!(*id, account);
                assert!(rows.iter().copied().eq(two));
            } else {
                assert!(b.is_empty());
            }
            if invalid && route != 0 {
                assert_eq!(result, Err(BatchError::Lookup(LookupError::PairIndex)));
                assert!(journal.is_empty());
                continue;
            }
            result.unwrap();
            let mut actual = [165; 712];
            match journal.as_slice() {
                [] => assert_eq!(route, 0),
                [entry] => {
                    let (kind, name) = match entry {
                        SignalEntry::Trigger { view, .. } => (1, &view.key),
                        SignalEntry::Running(view) => (2, &view.asset),
                    };
                    assert_eq!(kind, route, "converter");
                    assert_eq!(name, "@7");
                    entry.write_fields(&mut actual);
                }
                _ => panic!("duplicate append"),
            }
            if let Some(i) = actual[..192]
                .iter()
                .zip(expected)
                .position(|(a, b)| *a != b)
            {
                panic!("record byte {i}");
            }
            assert_eq!(actual[192..], [165; 520]);
        }
    }
    assert_eq!(totals, [6, 12, 6]);
    println!("miss trigger running {totals:?}, repeated with out-of-range pair");
}
