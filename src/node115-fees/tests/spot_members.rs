use node115_fees::{
    spot_books::Book,
    spot_exclusion::Exclusions,
    spot_index::{IndexError, SpotIndex},
    spot_members::{MemberBooks, ReadError},
    spot_routes::SpotRoutes,
    vlm::SpotQuote,
};
#[path = "../../node115-u64-key-hash/lib.rs"]
mod hash;

#[test]
fn through_quote() {
    let mut links = [[0; 24]; 2];
    links[0][8] = 2;
    links[1][8] = 1;
    for link in &mut links {
        link[16] = 9;
    }
    let mut pairs = [[0; 32]; 2];
    pairs[0][0] = 1;
    pairs[1][0] = 2;
    let mut next = [[0; 24]];
    next[0][8] = 9;
    next[0][16] = 17;
    let mut records = [[0; 120]];
    records[0][112] = 17;
    records[0][48] = 9;
    let books = [0, 99_999_947].map(|stored| Book {
        stored,
        keys: [0; 2],
    });
    let mut root = [0u8; 100];
    root[8] = 1;
    root[98] = 1;
    for seed in 0..32u64 {
        for mode in 0..10 {
            let mut groups = [[0; 160]; 2];
            groups[0][152] = 8;
            groups[1][152] = 9;
            groups[1][24] = if mode == 1 { 1 } else { 2 };
            groups[1][56] = 3 - groups[1][24];
            let mut controls = [[254; 80]; 2];
            let mut buckets = [[0; 64]; 2];
            let seeds = [[seed, 37], [seed + 1, 41]];
            let hashes = [0, 1].map(|i| hash::fresh_hash(seeds[i][0], seeds[i][1], [1, 9][i]));
            for (i, h) in hashes.into_iter().enumerate() {
                let step = (seed as usize + i) % 4;
                let pos = (h as usize + 8 * step * (step + 1)) % 64;
                controls[i][pos] = 255;
                for lane in [1, 15] {
                    let j = (pos + lane) % 64;
                    controls[i][j] = (h >> 57) as u8;
                    if lane == 15 {
                        buckets[i][j] = if mode == 2 + i {
                            0
                        } else if mode == 4 + i || (i == 1 && matches!(mode, 6 | 8)) {
                            2
                        } else {
                            1
                        };
                    }
                }
                controls[i].copy_within(..16, 64);
            }
            let [first, index] = [0, 1].map(|i| SpotIndex {
                controls: &controls[i],
                buckets: &buckets[i],
                seeds: seeds[i],
            });
            let lists: [&[u64]; 3] = [&[], &[0], if mode == 9 { &[1, 1] } else { &[1] }];
            let routes = SpotRoutes {
                first: if mode == 7 { &links[1..] } else { &links },
                second: if mode == 8 { &next } else { &[] },
                records: &records,
                pairs: &pairs,
                lists: &lists,
                metadata: &[[0; 344]; 3],
            };
            let reader = MemberBooks {
                books: &books,
                exclusions: Exclusions {
                    root: u64::from(mode == 6),
                    height: 0,
                    resolve: &|_| Some(&root),
                },
                groups: if mode == 7 { &groups[1..] } else { &groups },
                index,
            };
            let value = match reader.value(&routes, &[first; 3], 1, 199) {
                Ok(SpotQuote::Missing) => -2,
                Ok(SpotQuote::Converted(Some(n))) => n as i128,
                Err(ReadError::Index(IndexError::Candidate { index: 2, count: 2 })) => -3,
                _ => panic!("unexpected quote"),
            };
            assert_eq!(
                value,
                match mode {
                    0 | 7 => 51,
                    4 | 5 => -3,
                    _ => -2,
                }
            );
            println!("M {seed} {mode} {} {} {value}", hashes[0], hashes[1]);
        }
    }
}
