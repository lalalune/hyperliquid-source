use spot::{indexed::*, *};
use std::fmt::{self, Write};

struct Reject;
impl Write for Reject {
    fn write_str(&mut self, _: &str) -> fmt::Result {
        Err(fmt::Error)
    }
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
    let mut selected = 0u64;
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut f = line.splitn(5, ' ');
        let i: u64 = f.next().unwrap().parse().unwrap();
        selected |= 1 << i;
        let word = (1 << 63) + i;
        let mut field = || f.next().unwrap().parse::<f64>().unwrap().to_bits();
        let status = Tag200Status::from_words([word, field(), field()]).unwrap();
        let fail = f.next().unwrap() == "1";
        let expected = f.next().unwrap();
        assert_eq!(status.to_string(), expected, "status {i}");
        let account = [4; 20];
        let mut first = SideOneAccounts::Ring(Default::default());
        let mut value = [0; 104];
        value[..8].copy_from_slice(&7u64.to_le_bytes());
        let mut second =
            SideTwoAccounts::Ring([(account, SideTwoStore::Ring([(7, value)].into()))].into());
        let mut journal = Vec::new();
        let exit = second
            .journal_tag200(
                &mut first,
                account,
                7,
                [0; 12],
                status.word(),
                |raw| {
                    assert_eq!(raw, word);
                    if fail {
                        write!(Reject, "{status}")?;
                    }
                    Ok(status.to_string())
                },
                &[[3, 4]; 10],
                &[Decimals {
                    field_48: 2,
                    field_49: 8,
                }; 8],
                (&empty(), &empty()),
                &mut journal,
            )
            .unwrap();
        if fail {
            assert_eq!(exit, Tag200Exit::DisplayPanic);
            assert!(journal.is_empty());
        } else {
            assert_eq!(exit, Tag200Exit::Recorded);
            assert_eq!(journal[0].status, expected);
        }
        assert_eq!(second.account(account).selected(7).is_some(), fail);
        count += 1;
    }
    assert_eq!((selected.count_ones(), count), (16, 36));
    for i in 0..64 {
        for high in [0, 1 << 63, (1 << 63) + 64, u64::MAX - 63] {
            assert_eq!(
                Tag200Status::from_words([high + i, 0, 0]).is_some(),
                high == 1 << 63 && selected >> i & 1 != 0
            );
        }
    }
    println!("16 selected variants, {count} journal exits, 256 domain checks passed");
}
