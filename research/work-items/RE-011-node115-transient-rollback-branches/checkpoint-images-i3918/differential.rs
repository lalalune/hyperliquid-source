use model::rehash::{Guard, reserve::*};
use physical::{Address, Lanes, Transient, existing_slots, rollback_transient_record};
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
fn lanes(x: &[u8]) -> Lanes {
    Lanes(std::array::from_fn(|i| {
        u64::from_le_bytes(x[i * 8..i * 8 + 8].try_into().unwrap())
    }))
}
fn live<'a>(im: &'a Image<'_>) -> impl Iterator<Item = (usize, &'a [u8; 64])> {
    im.rows
        .iter()
        .enumerate()
        .filter(|(i, _)| im.guard.controls[*i] < 128)
}
fn main() {
    let mut totals = [0usize; 5];
    for case in include_bytes!("cases").chunks_exact(24) {
        let [length, cutoff, marker, spec, fault, want, flag, count] =
            <[u8; 8]>::try_from(&case[..8]).unwrap();
        let records: [[u8; 88]; 16] = std::array::from_fn(|i| {
            let mut r = [0; 88];
            r[0] = if i == marker as usize {
                12
            } else if i % 4 == 2 {
                8
            } else {
                10
            };
            r[20] = (i % 3) as u8;
            r[21] = i as u8;
            r[55] = (i % 2) as u8;
            if i % 5 != 0 {
                r[87] = i as u8 + 1
            }
            r
        });
        let mut journal = JournalImage {
            records: &records,
            length: length as usize,
            spec,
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
        let mut reference = Transient::default();
        let mut expect = vec![];
        let mut seen = vec![];
        for &index in &case[8..8 + count as usize] {
            let raw = &records[index as usize];
            if raw[0] == 8 {
                expect.push((*raw, flag != 0));
                totals[2] += 1;
            } else {
                assert!(rollback_transient_record(Some(&mut reference), raw));
                totals[1] += 1;
            }
        }
        let mut ctrl = 0x100000;
        let result = journal.revert(
            cutoff as usize,
            &mut ctx,
            &mut state,
            |n, _| {
                ctrl += 0x10000;
                Some(image(ctrl, n))
            },
            |_| panic!(),
            |raw, gate| {
                seen.push((*raw, gate));
                if fault != 0 { Err(()) } else { Ok(()) }
            },
        );
        assert_eq!(journal.length, want as usize);
        assert_eq!(seen, expect);
        if fault != 0 && !expect.is_empty() {
            assert_eq!(result, Err(RevertError::Other(())));
            totals[3] += 1;
        } else {
            assert_eq!(result, Ok(()))
        }
        let mut addresses = 0;
        for a in 0..3 {
            let mut addr = [0; 20];
            addr[19] = a;
            let idx = ctx.outer.find_address(&addr, state.seeds.hash(&addr));
            let slots = existing_slots(&mut reference, &Address(addr));
            assert_eq!(idx.is_some(), slots.is_some());
            if let Some(slots) = slots {
                addresses += 1;
                let row = &ctx.outer.rows[idx.unwrap()];
                let ptr = usize::from_le_bytes(row[24..32].try_into().unwrap());
                let actual = &ctx.inner[&ptr];
                assert_eq!(live(actual).count(), slots.len());
                for (_, pair) in live(actual) {
                    assert_eq!(slots.get(&lanes(pair)), Some(&lanes(&pair[32..])));
                    totals[4] += 1;
                }
            }
        }
        assert_eq!(ctx.outer.guard.items, addresses);
        totals[0] += 1;
    }
    println!(
        "cases={} transient={} delegated={} faults={} live_pairs={}",
        totals[0], totals[1], totals[2], totals[3], totals[4]
    );
}
