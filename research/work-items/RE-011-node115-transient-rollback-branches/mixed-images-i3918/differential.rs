use model::{
    Journal,
    rehash::{Guard, reserve::*},
};
use physical::{Address, Lanes, Transient, existing_slots, rollback_transient_record};
use std::collections::{BTreeMap, BTreeSet};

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
fn word(x: &[u8]) -> usize {
    usize::from_le_bytes(x[..8].try_into().unwrap())
}
fn live<'a>(im: &'a Image<'_>) -> impl Iterator<Item = (usize, &'a [u8; 64])> {
    im.rows
        .iter()
        .enumerate()
        .filter(|(i, _)| im.guard.controls[*i] < 128)
}
fn main() {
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
    let mut previous = BTreeMap::new();
    let mut allocated = BTreeSet::new();
    let mut released = BTreeSet::new();
    let mut next = 0x100000;
    let mut moves = 0;
    let mut calls = 0;
    let mut growth = 0;
    let mut failures = 0;
    for round in 0..39u8 {
        for offset in 0..64u8 {
            let a = (offset * 3 + round) % 64;
            let mut raw = [0; 88];
            raw[0] = 10;
            raw[20] = a;
            raw[21..24].fill(round);
            raw[55] = match round {
                0..=17 => round.saturating_sub(1),
                18..=34 => round - 18,
                _ => 0,
            };
            if !(round == 0 || (18..=34).contains(&round)) {
                raw[56] = round;
                raw[87] = a;
            }
            let rec = Journal::decode(&raw).unwrap();
            let before = ctx.outer.control;
            let mut retry = false;
            loop {
                let result = ctx.apply(
                    &mut state,
                    &rec,
                    |n, bytes| {
                        assert_eq!(bytes, n * 65 + 16);
                        if !retry && a % 5 == 0 {
                            return None;
                        }
                        next += 0x10000;
                        assert!(allocated.insert((next, bytes)));
                        Some(image(next + 64 * n, n))
                    },
                    |r| {
                        assert!(released.insert((r.base, r.bytes)));
                    },
                );
                assert!(released.is_subset(&allocated));
                match result {
                    Ok(()) => break,
                    Err(Failure::Allocation { .. }) => {
                        assert!(!retry);
                        for (_, row) in live(&ctx.outer) {
                            let c = word(&row[24..]);
                            assert!(c == 0x555500450150 || ctx.inner.contains_key(&c));
                        }
                        retry = true;
                        failures += 1
                    }
                    _ => panic!(),
                }
            }
            calls += 1;
            growth += usize::from(ctx.outer.control != before);
            assert!(rollback_transient_record(Some(&mut reference), &raw));
            let mut current = BTreeMap::new();
            let mut seen = BTreeSet::new();
            for (index, row) in live(&ctx.outer) {
                let addr = Address(row[..20].try_into().unwrap());
                let ctrl = word(&row[24..]);
                assert!(seen.insert(ctrl));
                assert!(ctx.inner.contains_key(&ctrl));
                let slots = &ctx.inner[&ctrl];
                assert_eq!(ctrl, slots.control);
                assert_eq!(word(&row[32..]), slots.rows.len() - 1);
                assert_eq!(word(&row[40..]), slots.guard.growth_left);
                assert_eq!(word(&row[48..]), slots.guard.items);
                let seed = word(&row[56..]);
                if let Some(&(old, ptr, s)) = previous.get(&addr.0) {
                    assert_eq!(seed, s);
                    if index != old {
                        moves += 1;
                        assert_eq!(ctrl, ptr)
                    }
                }
                assert!(current.insert(addr.0, (index, ctrl, seed)).is_none());
                let expected = existing_slots(&mut reference, &addr).unwrap();
                assert_eq!(expected.len(), slots.guard.items);
                assert_eq!(expected.len(), live(slots).count());
                for (_, entry) in live(slots) {
                    assert_eq!(expected.get(&lanes(entry)), Some(&lanes(&entry[32..])));
                }
            }
            assert_eq!(
                current.len(),
                if round == 0 {
                    0
                } else if round == 1 {
                    offset as usize + 1
                } else {
                    64
                }
            );
            assert_eq!(current.len(), ctx.outer.guard.items);
            assert_eq!(seen.len(), ctx.inner.len());
            let outstanding: BTreeSet<_> = ctx
                .inner
                .values()
                .chain([&ctx.outer])
                .filter(|im| !im.rows.is_empty())
                .map(|im| (im.control - 64 * im.rows.len(), 65 * im.rows.len() + 16))
                .collect();
            assert_eq!(
                allocated
                    .difference(&released)
                    .copied()
                    .collect::<BTreeSet<_>>(),
                outstanding
            );
            previous = current;
        }
    }
    assert!(moves > 0);
    println!(
        "calls={calls} outer_growth={growth} moved_rows={moves} allocations={} releases={} retries={failures}",
        allocated.len(),
        released.len()
    );
}
