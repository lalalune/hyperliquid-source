use foldhash::{SharedSeed, fast::FoldHasher};
use hashbrown::HashTable;
use model::{
    Journal,
    rehash::{
        Guard,
        reserve::{AddressSeeds, Image, RestoreState},
    },
};
use physical::Lanes;
use std::hash::{Hash, Hasher};
type Row = [u8; 64];
const SHARED: u64 = 0xc0ac29b7c97c50dd;
const SEED: u64 = 0xbe804717a0d97bb5;
fn digest(row: &Row) -> u64 {
    let mut h = FoldHasher::with_seed(SEED, SharedSeed::global_fixed());
    Lanes(std::array::from_fn(|i| {
        u64::from_le_bytes(row[8 * i..8 * i + 8].try_into().unwrap())
    }))
    .hash(&mut h);
    h.finish()
}
fn image<'a>(
    control: usize,
    rows: &'a mut [Row],
    controls: &'a mut [u8],
    items: usize,
    growth_left: usize,
) -> Image<'a> {
    Image {
        control,
        rows,
        guard: Guard {
            controls,
            items,
            growth_left,
        },
    }
}
fn main() {
    let mut totals = [0; 5];
    for home in 0..32 {
        for (count, keep) in (0..28).map(|k| (28, k)).chain([(15, 0), (16, 0)]) {
            let mut state = RestoreState {
                seeds: AddressSeeds {
                    table: 123,
                    shared: SHARED,
                },
                table_address: 456,
                stack_address: 0x7fffaaaabbb0,
                tls_word: 0xfedcba9876543210,
                load_bias: 0x555500000000,
            };
            let (mut addresses, mut outer_tags) = ([[0; 64]; 4], [255; 20]);
            let mut outer = image(0x1234, &mut addresses, &mut outer_tags, 0, 3);
            let keys: Vec<_> = (0u64..)
                .map(|i| {
                    let mut row = [0; 64];
                    for (dst, lane) in
                        row.chunks_mut(8)
                            .zip([i, i.rotate_left(33), !i, i.wrapping_mul(771)])
                    {
                        dst.copy_from_slice(&lane.to_le_bytes());
                    }
                    row
                })
                .filter(|k| digest(k) & 31 == home)
                .take(count)
                .enumerate()
                .map(|(i, mut r)| {
                    r[32..].fill(i as u8 + 1);
                    r
                })
                .collect();
            let mut map = HashTable::with_capacity(28);
            for &row in &keys {
                map.insert_unique(digest(&row), row, digest);
            }
            let mut rows = [[0xcc; 64]; 32];
            let mut tags = [255; 48];
            for v in &map {
                let h = digest(v);
                let i = map.find_bucket_index(h, |x| x == v).unwrap();
                rows[i] = *v;
                tags[i] = (h >> 57) as u8;
            }
            tags.copy_within(..16, 32);
            let mut slots = image(0x800000, &mut rows, &mut tags, count, 28 - count);
            let journal = |row: Row, zero: bool| {
                let mut b = [7; 88];
                b[0] = 10;
                b[24..].copy_from_slice(&row);
                if zero {
                    b[56..].fill(0);
                }
                Journal::decode(&b).unwrap()
            };
            assert_eq!(
                outer.erase_zero(state.seeds, &journal(keys[0], true), &mut slots),
                None
            );
            let first = journal(keys[0], false);
            let w = outer
                .prepare_restore(&mut state, &first, |_, _| panic!(), |_| panic!())
                .unwrap()
                .unwrap();
            for (field, x) in
                w.header
                    .chunks_exact_mut(8)
                    .zip([0x800000usize, 31, 28 - count, count])
            {
                field.copy_from_slice(&x.to_le_bytes());
            }
            let addr = outer
                .find_address(&first.address, state.seeds.hash(&first.address))
                .unwrap();
            let mut expected_tags = slots.guard.controls.to_vec();
            for v in &keys[keep..] {
                let rec = journal(*v, true);
                let growth = map.capacity() - map.len();
                let e = map.find_entry(digest(v), |x| x == v).ok().unwrap();
                let i = e.bucket_index();
                let old = e.remove().0;
                let empty = map.capacity() - map.len() > growth;
                totals[usize::from(empty)] += 1;
                expected_tags[i] = if empty { 255 } else { 128 };
                expected_tags.copy_within(..16, 32);
                for expected in [Some(old[32..].try_into().unwrap()), None] {
                    assert_eq!(outer.erase_zero(state.seeds, &rec, &mut slots), expected);
                    assert_eq!(outer.guard.items, 1);
                    assert_eq!(slots.guard.controls, expected_tags);
                    assert_eq!(slots.rows[i], old);
                    assert_eq!(slots.guard.items, map.len());
                    assert_eq!(slots.guard.growth_left, map.capacity() - map.len());
                    for (field, x) in outer.rows[addr][24..].chunks_exact(8).zip([
                        0x800000usize,
                        31,
                        map.capacity() - map.len(),
                        map.len(),
                        SEED as usize,
                    ]) {
                        assert_eq!(field, x.to_le_bytes());
                    }
                }
            }
            let mut row = keys[0];
            row[32..].fill(222);
            let rec = journal(row, false);
            let h = digest(&row);
            let exhausted = map.capacity() == map.len();
            map.reserve(1, digest);
            let expected = if let Some(v) = map.find_mut(h, |v| v[..32] == row[..32]) {
                Some(std::mem::replace(v, row)[32..].try_into().unwrap())
            } else {
                map.insert_unique(h, row, digest);
                None
            };
            let n = map.num_buckets();
            totals[if n == 64 {
                4
            } else if exhausted {
                3
            } else {
                2
            }] += 1;
            let (mut dest, mut suffix) = ([[0xcc; 64]; 64], [0xcc; 80]);
            let mut released = false;
            let before = state.tls_word;
            let write = outer
                .prepare_restore(&mut state, &rec, |_, _| panic!(), |_| panic!())
                .unwrap()
                .unwrap();
            assert_eq!(state.tls_word, before);
            assert_eq!(
                write
                    .insert(
                        &mut slots,
                        SHARED,
                        |b, size| {
                            assert_eq!((b, size), (64, 4176));
                            Some(image(0x900000, &mut dest, &mut suffix, 0, 0))
                        },
                        |_| released = true
                    )
                    .unwrap(),
                expected
            );
            assert_eq!(released, n == 64);
            assert_eq!(slots.rows.len(), n);
            assert_eq!(slots.guard.items, map.len());
            assert_eq!(slots.guard.growth_left, map.capacity() - map.len());
            let mut controls = vec![255; n + 16];
            for v in &map {
                let hash = digest(v);
                let i = map.find_bucket_index(hash, |x| x == v).unwrap();
                assert_eq!(&slots.rows[i], v);
                controls[i] = (hash >> 57) as u8;
            }
            if !exhausted && count == 16 {
                for (i, &tag) in expected_tags[..32].iter().enumerate() {
                    if tag == 128 && controls[i] == 255 {
                        controls[i] = 128;
                    }
                }
            }
            controls.copy_within(..16, n);
            assert_eq!(slots.guard.controls, controls);
        }
    }
    assert_eq!(totals, [13504, 480, 64, 448, 448]);
    println!("deleted empty ready compact grow {totals:?}");
}
