use foldhash::{SharedSeed, fast::FoldHasher};
use hashbrown::HashTable;
use model::rehash::{
    Guard,
    reserve::{AddressSeeds, Entry, Failure, Image},
};
use physical::Address;
use std::hash::{Hash, Hasher};

type Row = [u8; 64];

fn run(table: u64, n: usize, remove: usize, cluster: bool) -> usize {
    let cap = if n < 16 { n - 1 } else { n * 7 / 8 };
    let seeds = AddressSeeds {
        table,
        shared: 0xc0ac29b7c97c50dd,
    };
    let digest = |row: &Row| {
        let key = Address(row[..20].try_into().unwrap());
        let mut state = FoldHasher::with_seed(table, SharedSeed::global_fixed());
        key.hash(&mut state);
        let h = state.finish();
        assert_eq!(seeds.hash(&key.0), h);
        h
    };
    let row = |i: usize| {
        let mut data = [i as u8; 64];
        data[..8].copy_from_slice(&(i as u64).wrapping_mul(0xabcddcba12345679).to_le_bytes());
        if cluster {
            data[8..16].copy_from_slice(&seeds.shared.to_le_bytes());
            data[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        }
        data
    };
    let mut map = HashTable::with_capacity(cap);
    for i in 0..cap {
        map.insert_unique(digest(&row(i)), row(i), digest);
    }
    assert_eq!(map.num_buckets(), n);
    let mut tags = vec![255; n + 16];
    let mut rows = vec![[0; 64]; n];
    for i in 0..n {
        if let Some(data) = map.get_bucket(i) {
            tags[i] = (digest(data) >> 57) as u8;
            rows[i] = *data;
        }
    }
    for i in 0..remove {
        let e = map
            .find_entry(digest(&row(i)), |v| *v == row(i))
            .ok()
            .unwrap();
        tags[e.bucket_index()] = 128;
        e.remove();
    }
    assert_eq!(map.capacity(), map.len());
    tags.copy_within(..n.min(16), n.max(16));
    let mut image = Image {
        control: 0x100000,
        rows: &mut rows,
        guard: Guard {
            controls: &mut tags,
            items: map.len(),
            growth_left: 0,
        },
    };
    let check = |t: &Image, m: &HashTable<Row>| {
        assert_eq!(m.num_buckets(), t.rows.len());
        assert_eq!(m.len(), t.guard.items);
        assert_eq!(m.capacity() - m.len(), t.guard.growth_left);
        for i in 0..m.num_buckets() {
            let tag = t.guard.controls[i];
            assert_eq!(
                tag,
                t.guard.controls[((i.wrapping_sub(16)) & (m.num_buckets() - 1)) + 16]
            );
            assert_eq!(tag < 128, m.get_bucket(i).is_some());
            if let Some(data) = m.get_bucket(i) {
                assert_eq!(tag, (digest(data) >> 57) as u8);
                assert_eq!(t.rows[i], *data);
                assert_eq!(
                    t.find_address(data[..20].try_into().unwrap(), digest(data)),
                    Some(i)
                );
            }
        }
    };
    check(&image, &map);
    for i in remove..cap {
        let h = digest(&row(i));
        let index = map.find_bucket_index(h, |v| *v == row(i)).unwrap();
        assert_eq!(
            image.address_entry(
                seeds,
                row(i)[..20].try_into().unwrap(),
                |_, _| panic!(),
                |_| panic!()
            ),
            Ok(Entry::Present { index })
        );
    }
    let missing = row(cap);
    let address = missing[..20].try_into().unwrap();
    map.reserve(1, digest);
    let size = map.num_buckets();
    let mut next = vec![[0; 64]; size];
    let mut mirror = vec![0; size + 16];
    let mut releases = 0;
    if size > n {
        assert_eq!(
            image.address_entry(seeds, address, |_, _| None, |_| panic!()),
            Err(Failure::Allocation {
                bytes: 65 * size + 16,
                alignment: 16
            })
        );
        assert_eq!(image.guard.growth_left, 0);
    }
    let entry = image
        .address_entry(
            seeds,
            address,
            |b, bytes| {
                assert_eq!((b, bytes), (size, 65 * size + 16));
                Some(Image {
                    control: 0x200000,
                    rows: &mut next,
                    guard: Guard {
                        controls: &mut mirror,
                        items: 0,
                        growth_left: 0,
                    },
                })
            },
            |_| releases += 1,
        )
        .unwrap();
    assert_eq!(releases, usize::from(size > n));
    assert_eq!(
        entry,
        Entry::Reserved {
            hash: digest(&missing),
            address
        }
    );
    check(&image, &map);
    for i in (0..remove).chain([cap]) {
        assert_eq!(
            image.find_address(row(i)[..20].try_into().unwrap(), digest(&row(i))),
            None
        );
    }
    cap - remove
}
fn main() {
    let mut live = 0;
    for seed in [0, 1, u64::MAX, 0x9988776655443322] {
        for n in [4, 8, 16, 32, 64, 128, 256] {
            for cluster in [true, false] {
                live += run(seed, n, 0, cluster);
            }
            if n >= 32 {
                live += run(seed, n, n * 7 / 16 + 1, true);
                live += run(seed, n, n * 7 / 16, true);
            }
        }
    }
    println!("full hits {live}, growth 72, compaction 16, allocation failures 72");
}
