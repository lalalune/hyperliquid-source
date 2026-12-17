use foldhash::{SharedSeed, fast::FoldHasher};
use hashbrown::HashTable;
use model::{
    Journal,
    rehash::{
        Guard,
        reserve::{AddressSeeds, Image, RestoreState},
    },
};
use physical::{Address, Lanes, Slots, restore_slot};
use std::hash::{Hash, Hasher};

type Row = [u8; 64];
fn main() {
    let mut inserts = 0;
    let mut hits = 0;
    let mut grows = 0;
    let mut reused = 0;
    for cluster in [false, true] {
        let mut state = RestoreState {
            seeds: AddressSeeds {
                table: 0x0123456789abcdef,
                shared: 0xc0ac29b7c97c50dd,
            },
            table_address: 0x123456789abcdef0,
            stack_address: 0x7fffaaaabbb0,
            tls_word: 0xfedcba9876543210,
            load_bias: 0x555500000000,
        };
        let digest = |row: &Row| {
            let mut h = FoldHasher::with_seed(0x0123456789abcdef, SharedSeed::global_fixed());
            Address(row[..20].try_into().unwrap()).hash(&mut h);
            h.finish()
        };
        let mut rows = Vec::new();
        let mut tags = vec![255; 16];
        let mut map = HashTable::<Row>::new();
        let mut slots = Vec::<Slots>::new();
        let mut expected = include_str!("vectors.txt").lines();
        for id in 0..120u64 {
            if cluster && id == 24 {
                // A deletion inside a 24-element cluster retains a tombstone.
                let item = rows
                    .iter()
                    .find(|r: &&Row| r[..8] == 9u64.to_le_bytes())
                    .unwrap();
                let cap = map.capacity();
                let entry = map.find_entry(digest(item), |v| v == item).ok().unwrap();
                let i = entry.bucket_index();
                let n = rows.len();
                entry.remove();
                assert_eq!(map.capacity(), cap - 1);
                tags[i] = 128;
                tags.copy_within(..16, n);
            }
            let mut record = [0xa5; 88];
            record[0] = 10;
            record[1..9].copy_from_slice(&id.to_le_bytes());
            if cluster {
                record[9..17].copy_from_slice(&state.seeds.shared.to_le_bytes());
            } else {
                record[9..17].copy_from_slice(&(!id).to_le_bytes());
            }
            record[17..21].copy_from_slice(&0xfffffffdu32.to_le_bytes());
            record[24..56].fill(id as u8);
            slots.push(Slots::default());
            for pass in 0..3 {
                record[56..].fill(0);
                if pass > 0 {
                    record[56 + ((id as usize + pass) % 32)] = pass as u8;
                }
                let journal = Journal::decode(&record).unwrap();
                let mut row = [0u8; 64];
                row[..20].copy_from_slice(&journal.address);
                let h = digest(&row);
                let new = pass == 1;
                let len = map.len();
                let growth = map.capacity() - len;
                let mut before = state.tls_word;
                if new {
                    let mut fields = expected.next().unwrap().split_whitespace();
                    before = fields.next().unwrap().parse().unwrap();
                    let bytes = fields.next().unwrap();
                    for (i, b) in row[20..].iter_mut().enumerate() {
                        *b = u8::from_str_radix(&bytes[2 * i..2 * i + 2], 16).unwrap();
                    }
                    map.reserve(1, digest);
                    map.insert_unique(h, row, digest);
                    inserts += 1;
                }
                let size = if map.is_empty() { 0 } else { map.num_buckets() };
                let mut dest = vec![[0xcc; 64]; size];
                let mut suffix = vec![0xcc; size + 16];
                let old = rows.len();
                let mut t = Image {
                    control: 0x800000,
                    rows: &mut rows,
                    guard: Guard {
                        controls: &mut tags,
                        items: len,
                        growth_left: growth,
                    },
                };
                let mut released = false;
                if id == 0 && new {
                    let saved = state.tls_word;
                    assert!(
                        t.prepare_restore(&mut state, &journal, |_, _| None, |_| panic!())
                            .is_err()
                    );
                    assert_eq!(saved, state.tls_word);
                }
                let result = t
                    .prepare_restore(
                        &mut state,
                        &journal,
                        |n, _| {
                            assert!(new && size > old);
                            assert_eq!(n, size);
                            grows += 1;
                            Some(Image {
                                control: 0x900000,
                                rows: &mut dest,
                                guard: Guard {
                                    controls: &mut suffix,
                                    items: 0,
                                    growth_left: 0,
                                },
                            })
                        },
                        |_| released = true,
                    )
                    .unwrap();
                assert_eq!(released, size > old && old > 0);
                assert_eq!(before, state.tls_word);
                if pass == 0 {
                    assert!(result.is_none());
                } else {
                    let write = result.unwrap();
                    let pos = map
                        .find_bucket_index(h, |v| v[..20] == journal.address)
                        .unwrap();
                    let current = map.get_bucket_mut(pos).unwrap();
                    assert_eq!(write.header, &current[24..]);
                    assert_eq!(write.key, &record[24..56]);
                    assert_eq!(write.value, &record[56..]);
                    let lanes = |a: &[u8; 32]| {
                        Lanes(std::array::from_fn(|i| {
                            u64::from_le_bytes(a[i * 8..i * 8 + 8].try_into().unwrap())
                        }))
                    };
                    let displaced = restore_slot(
                        &mut slots[id as usize],
                        lanes(write.key),
                        lanes(write.value),
                    );
                    if new {
                        assert!(displaced.is_none());
                        // Simulate an owned inner header so the next hit and
                        // all later migrations must preserve nonempty state.
                        let words = [0x100000 + id * 4096, 3, 2, 1];
                        for (i, x) in words.into_iter().enumerate() {
                            write.header[8 * i..8 * i + 8].copy_from_slice(&x.to_le_bytes());
                            current[24 + 8 * i..32 + 8 * i].copy_from_slice(&x.to_le_bytes());
                        }
                        if cluster && id == 24 {
                            assert_eq!(growth, t.guard.growth_left);
                            reused += 1;
                        }
                    } else {
                        let mut prior = [0; 32];
                        prior[(id as usize + 1) % 32] = 1;
                        assert_eq!(displaced, Some(lanes(&prior)));
                        hits += 1;
                    }
                }
                assert_eq!(t.guard.items, map.len());
                assert_eq!(t.guard.growth_left, map.capacity() - map.len());
                for i in 0..size {
                    if let Some(v) = map.get_bucket(i) {
                        assert_eq!(t.rows[i], *v);
                        let tag = (digest(v) >> 57) as u8;
                        assert_eq!(t.guard.controls[i], tag);
                        assert_eq!(
                            t.guard.controls[(i.wrapping_sub(16) & (size - 1)) + 16],
                            tag
                        );
                    } else {
                        assert!(t.guard.controls[i] >= 128);
                    }
                }
                if old != size {
                    rows = dest;
                    tags = suffix;
                }
            }
        }
    }
    println!(
        "vacancies {inserts} replacements {hits} zero skips {inserts} allocations {grows} tombstones reused {reused}"
    );
}
