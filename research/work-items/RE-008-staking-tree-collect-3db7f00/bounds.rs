// SPDX-License-Identifier: MIT
// Compiled only against the system allocator. Use independently accumulated
// last-write positions as the sorted map oracle for both layouts.
fn main() {
    use std::collections::VecDeque;
    use std::mem::{align_of, size_of};
    assert_eq!((size_of::<(K, V)>(), align_of::<(K, V)>()), (48, 4));
    assert_eq!((size_of::<(K, Link)>(), align_of::<(K, Link)>()), (41, 1));
    let mut cases = 0;
    let mut wrapped = 0;
    for cap in [0usize, 1, 2, 3, 4, 5, 7, 8, 19, 20, 21, 22, 63, 64, 65, 128] {
        for head in 0..cap.max(1) {
            for len in 0..=cap {
                let mut links_q = VecDeque::with_capacity(cap);
                let mut life_q = VecDeque::with_capacity(cap);
                let mut expected = [None; 67];
                for n in 0..cap + head {
                    if n >= cap {
                        links_q.pop_front();
                        life_q.pop_front();
                    }
                    let k = (n * 29) % 67;
                    let mut key = [0x71; 20];
                    key[19] = k as u8;
                    links_q.push_back((
                        key,
                        match n % 3 {
                            0 => Link::A([n as u8; 20]),
                            1 => Link::B([n as u8; 20]),
                            _ => Link::C,
                        },
                    ));
                    life_q.push_back((
                        key,
                        V {
                            a: n as u32,
                            a2: 2,
                            a3: 3,
                            a4: 4,
                            a5: 5,
                            a6: 6,
                            b: n % 2 == 0,
                            c: 7,
                            d: 8,
                            e: n as u8,
                        },
                    ));
                    if (head..head + len).contains(&n) {
                        expected[k] = Some(n);
                    }
                }
                links_q.truncate(len);
                life_q.truncate(len);
                wrapped += usize::from(!life_q.as_slices().1.is_empty());
                let mut left = links(links_q).into_iter();
                let mut right = convert(life_q).into_iter();
                for (k, value) in expected.into_iter().enumerate() {
                    if let Some(n) = value {
                        let (key, row) = left.next().unwrap();
                        let (other, v) = right.next().unwrap();
                        assert_eq!(key, other);
                        assert_eq!(&key[..19], &[0x71; 19]);
                        assert_eq!(key[19], k as u8);
                        match (row, n % 3) {
                            (Link::A(x), 0) | (Link::B(x), 1) => assert_eq!(x, [n as u8; 20]),
                            (Link::C, 2) => (),
                            _ => panic!("wrong link"),
                        }
                        assert_eq!(
                            [v.a, v.a2, v.a3, v.a4, v.a5, v.a6],
                            [n as u32, 2, 3, 4, 5, 6]
                        );
                        assert_eq!((v.b, v.c, v.d, v.e), (n % 2 == 0, 7, 8, n as u8));
                    }
                }
                assert!(left.next().is_none() && right.next().is_none());
                cases += 1;
            }
        }
    }
    println!("{cases} ring cases per conversion, {wrapped} wrapped");
}
