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
    let logs: [[usize; 10]; 4] = std::array::from_fn(|i| [0, 0, 0, 100 + i, 0, 0, 0, 0, 0, 0]);
    let mut records = [[0u8; 88]; 3];
    records[0][0] = 8;
    records[1][0] = 10;
    records[1][87] = 9;
    records[2][0] = 8;
    records[2][1] = 2;
    let mut counts = [0; 9];
    for line in include_str!("cases").lines() {
        let mut words = line.split_whitespace().map(|x| x.parse::<usize>().unwrap());
        let [
            status,
            depth,
            cut,
            j,
            s,
            n,
            post,
            fault,
            route,
            after,
            l,
            k,
            m,
            live,
        ] = std::array::from_fn(|_| words.next().unwrap());
        counts[route] += 1;
        let mut owner = CheckpointOwner {
            depth,
            logs: &logs,
            log_len: cut,
            secondary_len: s,
            journal: JournalImage {
                records: &records,
                length: j,
                spec: 3,
            },
        };
        let Some(frame) = owner.enter_frame() else {
            assert_eq!(
                (
                    route,
                    owner.depth,
                    owner.log_len,
                    owner.journal.length,
                    owner.secondary_len
                ),
                (8, depth, cut, j, s)
            );
            continue;
        };
        assert_ne!(route, 8);
        assert_eq!(frame.owner.depth, depth + 1);
        frame.owner.depth = post;
        frame.owner.log_len = n;
        frame.owner.secondary_len = 4;
        frame.owner.journal.length = 3;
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
        let undo = Undo {
            images: &mut ctx,
            state: &mut state,
            allocate: |count, _| {
                ctrl += 0x10000;
                Some(image(ctrl, count))
            },
            release: |_| panic!("unexpected release"),
            drop_log: |row: LogDrop<'_>| {
                seen.borrow_mut().push(row.table);
                if fault == 2 { Err(row.index) } else { Ok(()) }
            },
            other: |raw: &[u8; 88], _: bool| {
                seen.borrow_mut().push(200 + raw[1] as usize);
                Ok(())
            },
        };
        let result = frame.provider(
            status as u8,
            |rows| {
                seen.borrow_mut().push(300);
                assert_eq!(rows.as_ptr(), logs[cut..].as_ptr());
                assert_eq!(rows.len(), n - cut);
                if fault == 1 {
                    Err(42)
                } else {
                    Ok([11, 22, rows.len()])
                }
            },
            undo,
        );
        let expected = match route {
            0 => Ok(ProviderExit::Continue),
            1 => Ok(ProviderExit::Special),
            2 => Ok(ProviderExit::Commit([0, 8, 0])),
            3 => Ok(ProviderExit::Revert([11, 22, n - cut])),
            4 => Err(FrameError::ShortLogs),
            5 => Err(FrameError::Collect(42)),
            6 => Err(FrameError::Revert(CheckpointError::Log(cut))),
            7 => Err(FrameError::Revert(CheckpointError::DoubleFault(
                cut,
                cut + 1,
            ))),
            _ => panic!(),
        };
        assert_eq!(result, expected);
        assert_eq!(
            [
                owner.depth,
                owner.log_len,
                owner.journal.length,
                owner.secondary_len
            ],
            [after, l, k, m]
        );
        assert_eq!(seen.into_inner(), words.collect::<Vec<_>>());
        assert_eq!(ctx.inner.len(), live);
        if live != 0 {
            assert!(
                ctx.inner
                    .values()
                    .next()
                    .unwrap()
                    .rows
                    .iter()
                    .any(|r| r[63] == 9)
            );
        }
    }
    println!("{counts:?}");
}
