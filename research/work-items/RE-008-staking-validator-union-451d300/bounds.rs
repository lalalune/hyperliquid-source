use std::mem::{offset_of, size_of};
fn key(i: usize) -> Key {
    let mut k = [0; 20];
    k[19] = i as u8;
    k
}
fn main() {
    assert_eq!(offset_of!(State, profiles), 0xd0);
    assert_eq!(offset_of!(State, extra), 0x2d8);
    assert_eq!(size_of::<(Key, Profile)>(), 112);
    let mut count = 0;
    for n in [0, 1, 2, 3, 4, 5, 11, 12, 19, 20, 21, 63, 64, 65, 100] {
        for tree in [true, false] {
            for extra_count in [0, 1, 4, 20, 21, 65] {
                let row = |i| {
                    (
                        key(i * 2),
                        Profile {
                            prefix: [1; 60],
                            signer: [0xff; 20],
                            tail: 0,
                        },
                    )
                };
                let profiles = if tree {
                    L1Map::Large((0..n).map(row).collect())
                } else {
                    let mut q = VecDeque::with_capacity(n + 1);
                    for i in 0..n {
                        q.push_back(row(i));
                    }
                    if n > 0 {
                        q.push_back(row(0));
                        q.drain(..n);
                        q.extend((1..n).map(row));
                    }
                    if n > 1 {
                        assert!(!q.as_slices().1.is_empty());
                    }
                    L1Map::Small(q)
                };
                let s = State {
                    before: [0; 0xd0],
                    profiles,
                    middle: [0; 0x1e8],
                    extra: (0..extra_count).map(key).collect(),
                };
                let got = validators(&s);
                let want: Vec<_> = (0..200)
                    .filter(|i| *i < extra_count || (*i % 2 == 0 && *i / 2 < n))
                    .map(key)
                    .collect();
                assert_eq!(got.into_iter().collect::<Vec<_>>(), want);
                count += 1;
            }
        }
    }
    println!("{count} union cases");
}
