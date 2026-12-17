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
use std::cell::RefCell;
fn main() {
    let mut totals = [0usize; 4];
    let logs: [[usize; 10]; 5] = std::array::from_fn(|i| {
        let mut row = std::array::from_fn(|k| 100 * i + k);
        row[0] = [0, 3, usize::MAX, 1 << 59, 1][i];
        row
    });
    let mut records = [[0u8; 88]; 3];
    records[0][0] = 8;
    records[1][0] = 10;
    records[1][87] = 9;
    records[2][0] = 8;
    records[2][1] = 2;
    for line in include_str!("cases").lines() {
        let mut w = line.split_whitespace().map(|x| x.parse::<usize>().unwrap());
        let [
            depth,
            len,
            cut,
            j,
            s,
            faults,
            after,
            n,
            k,
            m,
            first,
            second,
            live,
        ] = std::array::from_fn(|_| w.next().unwrap());
        let mut owner = CheckpointOwner {
            depth,
            logs: &logs,
            log_len: len,
            secondary_len: 4,
            journal: JournalImage {
                records: &records,
                length: 3,
                spec: 3,
            },
        };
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
        let mut ctrl = 0x100000;
        let result = owner.revert_checkpoint(
            [cut, j, s],
            (&mut ctx, &mut state),
            |count, _| {
                ctrl += 0x10000;
                Some(image(ctrl, count))
            },
            |r| {
                seen.borrow_mut()
                    .extend([1, r.base, r.bytes, r.flags as usize])
            },
            |r| {
                let i = r.index;
                assert_eq!(r.tail.as_ptr(), logs[i][6..].as_ptr());
                seen.borrow_mut()
                    .extend([2, i, r.table, r.data, r.length, r.tail.len()]);
                if faults & (1 << i) != 0 {
                    Err(i)
                } else {
                    Ok(())
                }
            },
            |raw, flag| {
                seen.borrow_mut()
                    .extend([3, raw[1] as usize, flag as usize]);
                Ok(())
            },
        );
        assert_eq!(
            [
                owner.depth,
                owner.log_len,
                owner.journal.length,
                owner.secondary_len
            ],
            [after, n, k, m]
        );
        assert_eq!(seen.into_inner(), w.collect::<Vec<_>>());
        let expected = if second < 5 {
            totals[2] += 1;
            Err(CheckpointError::DoubleFault(first, second))
        } else if first < 5 {
            totals[1] += 1;
            Err(CheckpointError::Log(first))
        } else {
            totals[0] += 1;
            Ok(())
        };
        assert_eq!(result, expected);
        assert_eq!(ctx.outer.guard.items, live);
        assert_eq!(ctx.inner.len(), live);
        if live == 1 {
            let slots = ctx.inner.values().next().unwrap();
            let mut expected = [0; 64];
            expected[63] = 9;
            assert_eq!(slots.guard.items, 1);
            assert!(
                slots
                    .rows
                    .iter()
                    .enumerate()
                    .any(|(i, row)| slots.guard.controls[i] < 128 && row == &expected)
            );
            totals[3] += 1;
        }
    }
    println!(
        "normal={} resumed={} double={} restored={}",
        totals[0], totals[1], totals[2], totals[3]
    );
}
