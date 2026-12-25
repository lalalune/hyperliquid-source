use spot::{indexed::*, *};
use std::io::stdin;

fn empty<const N: usize>() -> LinkTable<'static, N> {
    LinkTable {
        rows: &[],
        controls: &[],
        buckets: &[],
        seeds: [0; 2],
    }
}

fn main() {
    let mut totals = [0; 4];
    for line in stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let word = fields.next().unwrap().parse::<u64>().unwrap();
        let ok = fields.next().unwrap() == "1";
        let key = fields.next().unwrap().parse().unwrap();
        let expected = fields.next().unwrap();
        let account = [4; 20];
        let mut first = SideOneAccounts::Ring(Default::default());
        let mut value = [0; 104];
        value[..8].copy_from_slice(&7u64.to_le_bytes());
        let mut second =
            SideTwoAccounts::Ring([(account, SideTwoStore::Ring([(7, value)].into()))].into());
        let mut journal = Vec::new();
        let mut called = false;
        let result = second
            .journal_tag200(
                &mut first,
                account,
                key,
                [0; 12],
                word,
                |raw| {
                    called = true;
                    assert_eq!(raw, word);
                    if ok {
                        Ok("formatted".into())
                    } else {
                        Err(std::fmt::Error)
                    }
                },
                if ok { &[[3, 4]; 10] } else { &[] },
                &[Decimals {
                    field_48: 2,
                    field_49: 8,
                }; 8],
                (&empty(), &empty()),
                &mut journal,
            )
            .unwrap();
        let (route, i) = match result {
            Tag200Exit::Continue => ("bypass", 0),
            Tag200Exit::DisplayPanic => ("panic", 1),
            Tag200Exit::Recorded => ("convert", 2),
            Tag200Exit::Missing => ("missing", 3),
        };
        assert_eq!(route, expected, "word={word}");
        assert_eq!(called, matches!(route, "convert" | "panic"));
        assert_eq!(
            second.account(account).selected(7).is_none(),
            route == "convert"
        );
        assert_eq!(journal.len(), usize::from(route == "convert"));
        if let Some(row) = journal.first() {
            assert_eq!(row.status, "formatted");
            assert_eq!(row.view.key, key);
        }
        totals[i] += 1;
    }
    assert_eq!(totals.iter().sum::<usize>(), 385);
    println!("bypass panic convert missing = {totals:?}");
}
