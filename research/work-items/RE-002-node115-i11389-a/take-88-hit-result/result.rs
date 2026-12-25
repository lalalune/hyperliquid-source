// SPDX-License-Identifier: MIT
#[repr(C)]
pub struct Answer {
    bytes: Vec<u8>,
    rows: Vec<Output>,
    total: usize,
}

#[no_mangle]
pub fn finish(bytes: &Vec<u8>, mut rows: Vec<Output>, limited: bool) -> Answer {
    let total = rows.len();
    rows.sort_by_key(|x| std::cmp::Reverse(Rank(x.1[1])));
    let bytes = bytes.clone();
    let rows = if limited {
        rows.into_iter().take(5000).collect()
    } else {
        rows
    };
    Answer { bytes, rows, total }
}

#[test]
fn results() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<Output>(), 88);
    assert_eq!(offset_of!(Output, 1) + 8, 40);
    assert_eq!(offset_of!(Answer, rows), 24);
    assert_eq!(offset_of!(Answer, total), 48);
    assert_eq!(size_of::<Answer>(), 56);
    let mut cases = 0;
    for n in [0usize, 1, 2, 20, 21, 4999, 5000, 5001, 10001] {
        for limited in [false, true] {
            for len in [0, 1, 31, 4096, 4097] {
                let mut bytes = Vec::with_capacity(len + 17);
                bytes.extend((0..len).map(|x| x as u8));
                let mut rows = Vec::with_capacity(n + 7);
                for j in 0..n {
                    let id = j as u64;
                    let v = [0., (j % 7) as f64, 0.];
                    let head = if j % 2 == 0 {
                        L1Map::Ring(VecDeque::from([(id, v)]))
                    } else {
                        L1Map::Tree(BTreeMap::from([(id, v)]))
                    };
                    rows.push(Output(head, v, id, [j as u8; 20]));
                }
                let answer = finish(&bytes, rows, limited);
                assert_eq!(answer.total, n);
                assert_eq!(answer.bytes, bytes);
                assert_eq!(answer.bytes.capacity(), len);
                if len == 0 {
                    assert_eq!(answer.bytes.as_ptr() as usize, 1);
                } else {
                    assert_ne!(answer.bytes.as_ptr(), bytes.as_ptr());
                }
                let count = if limited { n.min(5000) } else { n };
                assert_eq!(answer.rows.len(), count);
                let expected = (0..7).rev().flat_map(|k| (k..n).step_by(7));
                for (row, j) in answer.rows.iter().zip(expected) {
                    assert_eq!(row.2, j as u64);
                    assert_eq!(row.0.iter().next(), Some((&row.2, &row.1)));
                }
                cases += 1;
            }
        }
    }
    println!("passed {cases} result cases");
}
