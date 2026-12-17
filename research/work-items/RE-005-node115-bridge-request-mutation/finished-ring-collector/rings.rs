#![forbid(unsafe_code)]
mod collect;
mod linear;

#[test]
fn wrapped_spans_and_duplicate_values() {
    use std::collections::VecDeque;
    use std::num::NonZeroU32;
    let mut cases = 0;
    for cap in [1, 2, 5, 20, 21, 64, 65, 97] {
        for head in 0..cap {
            for len in 0..=cap {
                let make = || {
                    let mut rows = VecDeque::with_capacity(cap);
                    for i in 0..cap + head {
                        if i >= cap {
                            rows.pop_front();
                        }
                        rows.push_back((
                            ([4; 20], (i % 17) as u64, ()),
                            (NonZeroU32::MIN, i as u32, 9),
                        ));
                    }
                    rows.truncate(len);
                    rows
                };
                let rows = make();
                assert_eq!(rows.as_slices().1.len(), len.saturating_sub(cap - head));
                let map = collect::promote(make());
                let vec = linear::linearize(rows.into_iter());
                assert_eq!(vec.len(), len);
                assert_eq!(collect::extra::linearize(make()), vec);
                for (j, row) in vec.iter().enumerate() {
                    assert_eq!(row.1 .1, (head + j) as u32);
                }
                assert_eq!(map.len(), len.min(17));
                for (key, value) in map {
                    let last = (head..head + len)
                        .rev()
                        .find(|i| *i % 17 == key.1 as usize)
                        .unwrap();
                    assert_eq!(value.1, last as u32);
                }
                cases += 1;
            }
        }
    }
    println!("ring cases {cases}");
}
