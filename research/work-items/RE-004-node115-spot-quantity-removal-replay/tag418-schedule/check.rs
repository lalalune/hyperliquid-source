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
        let expected = bytes::<192>(f[10]);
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
            let mut heap = Vec::new();
            let rows = f[12..]
                .iter()
                .map(|s| {
                    let mut row = [0; 648];
                    row[600..624].copy_from_slice(&bytes::<24>(s));
                    row
                })
                .collect::<Vec<_>>();
            let mut diagnostics = Vec::new();
            let result = second.journal_tag418(
                &mut first,
                account,
                key,
                clock,
                &rows,
                |site| {
                    diagnostics.push(match site {
                        QuantityOverflow::RowAmount => "0x642d228",
                        QuantityOverflow::RowFixed => "0x642d3e0",
                        QuantityOverflow::StoredAmount => "0x64374f8",
                        QuantityOverflow::StoredFixed => "0x6432f40",
                    })
                },
                &pairs[..if invalid { 7 } else { 10 }],
                &tokens,
                (&empty(), &empty()),
                &mut heap,
                &mut journal,
            );
            assert_eq!(
                diagnostics.join(","),
                f[11].trim_matches('-'),
                "overflow order"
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
                let expected = (f[8] != "-").then(|| (key, bytes::<104>(f[8])));
                assert!(rows.iter().copied().eq(expected), "running row");
            } else {
                assert!(b.is_empty());
            }
            if let Some((id, SideOneStore::Ring(rows))) = a.front() {
                assert_eq!(*id, account);
                assert!(rows.iter().copied().eq(one));
            } else {
                assert!(a.is_empty());
            }
            let queued = (f[9] != "-").then(|| bytes::<40>(f[9]));
            assert!(heap.into_iter().eq(queued), "queue row");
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
    assert_eq!(totals, [185, 105, 105]);
    println!("no-journal trigger running {totals:?}, repeated with out-of-range pair");
}
