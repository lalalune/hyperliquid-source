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
    let mut count = 0;
    for line in stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let key: u64 = fields.next().unwrap().parse().unwrap();
        let value = bytes::<104>(fields.next().unwrap());
        let clock = bytes(fields.next().unwrap());
        let account = bytes(fields.next().unwrap());
        let expected = bytes::<712>(fields.next().unwrap());
        let mut first =
            SideOneAccounts::Ring([(account, SideOneStore::Ring([(key, [0; 88])].into()))].into());
        let mut second =
            SideTwoAccounts::Ring([(account, SideTwoStore::Ring([(key, value)].into()))].into());
        let pairs = [[3, 4]; 10];
        let decimals = [Decimals {
            field_48: 2,
            field_49: 8,
        }; 8];
        let mut journal = vec![];
        let append = |second: &mut SideTwoAccounts,
                      first: &mut SideOneAccounts,
                      journal: &mut Vec<ConvertedEntry>,
                      rows: &[[u64; 2]]| {
            second.journal_conversion(
                first,
                account,
                key,
                clock,
                "text".into(),
                rows,
                &decimals,
                (&empty(), &empty()),
                journal,
            )
        };
        assert_eq!(
            append(&mut second, &mut first, &mut journal, &pairs[..7]),
            Err(BatchError::Lookup(LookupError::PairIndex))
        );
        assert!(journal.is_empty());
        for _ in 0..3 {
            append(&mut second, &mut first, &mut journal, &pairs).unwrap();
        }
        // First hit consumes the other store. Second hit consumes the view
        // source. A third probe has no quantity to convert.
        assert_eq!(journal.len(), 2);
        for row in &journal {
            assert_eq!(row.view.asset, "@7");
            assert_eq!(row.status, "text");
            let mut actual = [165; 712];
            row.write_fields(&mut actual);
            if let Some(at) = actual.iter().zip(expected).position(|(a, b)| *a != b) {
                panic!("record {key} byte {at} differs");
            }
        }
        println!(
            "key={key} calls={} two entries equal, then miss",
            fields.next().unwrap()
        );
        count += 1;
    }
    assert_eq!(count, 14);
}
