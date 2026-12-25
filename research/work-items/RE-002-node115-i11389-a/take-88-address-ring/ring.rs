// SPDX-License-Identifier: MIT
use std::collections::{BTreeMap, VecDeque};
pub type Address = [u8; 20];
pub enum Index<V> {
    Ring(VecDeque<(Address, V)>),
    Tree(BTreeMap<Address, V>),
}
#[repr(C)]
pub struct Group {
    pub label: Vec<u8>,
    pub members: Index<[u32; 3]>,
    pub remaining: [u64; 3],
}
#[no_mangle]
#[inline(never)]
pub fn locate(q: &VecDeque<(Address, Group)>, a: &Address) -> Result<usize, usize> {
    q.binary_search_by(|x| x.0.cmp(a))
}

#[test]
fn split_search() {
    assert_eq!(std::mem::size_of::<Group>(), 80);
    assert_eq!(std::mem::size_of::<(Address, Group)>(), 104);
    assert_eq!(std::mem::offset_of!((Address, Group), 1), 24);
    assert_eq!(std::mem::offset_of!(Group, members), 24);
    let mut counts = [0; 2];
    for n in 0..=32 {
        for head in 0..=32 {
            let mut q = VecDeque::with_capacity(33);
            let row = |i: u8| {
                let mut a = [0; 20];
                a[19] = i;
                (
                    a,
                    Group {
                        label: vec![i],
                        members: Index::Ring(VecDeque::new()),
                        remaining: [0; 3],
                    },
                )
            };
            for _ in 0..head {
                q.push_back(row(0));
            }
            for _ in 0..head {
                q.pop_front();
            }
            for i in 0..n {
                q.push_back(row(2 * i + 1));
            }
            for key in 0..=65 {
                let a = row(key).0;
                let result = locate(&q, &a);
                let expected = if key % 2 == 1 && key / 2 < n {
                    Ok((key / 2) as usize)
                } else {
                    Err((key / 2).min(n) as usize)
                };
                assert_eq!(result, expected);
                counts[usize::from(!q.as_slices().1.is_empty())] += 1;
            }
        }
    }
    assert!(counts[1] > 0);
    println!("contiguous and wrapped queries {counts:?}");
}
