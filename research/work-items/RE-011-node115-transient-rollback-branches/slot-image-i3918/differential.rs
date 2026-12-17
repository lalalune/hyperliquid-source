use foldhash::{SharedSeed, fast::FoldHasher};
use hashbrown::HashTable;
use model::{
    Journal,
    rehash::{
        Guard,
        reserve::{AddressSeeds, Failure, Image, RestoreState},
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
    let mut totals = [0; 4];
    for cluster in [false, true] {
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
        let mut rows = vec![];
        let mut tags = vec![255; 16];
        let mut ctrl = 0x555500450150;
        let mut map = HashTable::<Row>::new();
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
            .filter(|k| !cluster || digest(k) & 255 == 253)
            .take(160)
            .collect();
        for mut row in keys {
            let h = digest(&row);
            for pass in 1..=2 {
                row[32..].fill(pass);
                let mut record = [7; 88];
                record[0] = 10;
                record[24..].copy_from_slice(&row);
                let journal = Journal::decode(&record).unwrap();
                let write = outer
                    .prepare_restore(&mut state, &journal, |_, _| panic!(), |_| panic!())
                    .unwrap()
                    .unwrap();
                let len = map.len();
                let growth = map.capacity() - len;
                map.reserve(1, digest);
                let expected = if let Some(v) = map.find_mut(h, |v| v[..32] == row[..32]) {
                    Some(std::mem::replace(v, row)[32..].try_into().unwrap())
                } else {
                    map.insert_unique(h, row, digest);
                    None
                };
                let n = map.num_buckets();
                let old = rows.len();
                let grow = n != old;
                let next = if grow { ctrl + 0x10000 } else { ctrl };
                let mut dest = vec![[0xcc; 64]; n];
                let mut suffix = vec![0xcc; n + 16];
                let mut slots = image(ctrl, &mut rows, &mut tags, len, growth);
                if grow {
                    let before = *write.header;
                    let attempt = model::rehash::reserve::SlotWrite {
                        header: write.header,
                        key: write.key,
                        value: write.value,
                    };
                    assert_eq!(
                        attempt.insert(&mut slots, SHARED, |_, _| None, |_| panic!()),
                        Err(Failure::Allocation {
                            bytes: 65 * n + 16,
                            alignment: 16
                        })
                    );
                    assert_eq!(*write.header, before);
                    totals[2] += 1;
                    if pass == 2 {
                        totals[3] += 1;
                    }
                }
                let header = &mut *write.header;
                let attempt = model::rehash::reserve::SlotWrite {
                    header,
                    key: write.key,
                    value: write.value,
                };
                let mut freed = None;
                let result = attempt
                    .insert(
                        &mut slots,
                        SHARED,
                        |count, bytes| {
                            assert!(grow);
                            assert_eq!((count, bytes), (n, 65 * n + 16));
                            Some(image(next, &mut dest, &mut suffix, 0, 0))
                        },
                        |r| assert!(freed.replace((r.base, r.bytes, r.flags)).is_none()),
                    )
                    .unwrap();
                assert_eq!(result, expected);
                totals[pass as usize - 1] += 1;
                assert_eq!(
                    freed,
                    (grow && old != 0).then_some((ctrl - old * 64, 65 * old + 16, 0))
                );
                for (part, word) in header.chunks_exact(8).zip([
                    next,
                    n - 1,
                    map.capacity() - map.len(),
                    map.len(),
                    SEED as usize,
                ]) {
                    assert_eq!(part, word.to_le_bytes());
                }
                let mut controls = vec![255; n + 16];
                for v in &map {
                    let hash = digest(v);
                    let i = map.find_bucket_index(hash, |x| x == v).unwrap();
                    assert_eq!(&slots.rows[i], v);
                    controls[i] = (hash >> 57) as u8;
                    if i < 16 {
                        controls[n.max(16) + i] = controls[i];
                    }
                }
                assert_eq!(slots.guard.controls, controls);
                if grow {
                    rows = dest;
                    tags = suffix;
                    ctrl = next;
                }
            }
        }
    }
    assert_eq!(totals, [320, 320, 14, 12]);
    println!("insert replace failed_allocations_retried growth_on_hit {totals:?}");
}
