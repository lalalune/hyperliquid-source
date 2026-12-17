use std::collections::VecDeque;
pub type Orders = VecDeque<(u64, [u8; 104])>;
pub fn order(q: &Orders, k: u64) -> Result<usize, usize> {
    q.binary_search_by(|x| x.0.cmp(&k))
}

#[test]
fn split_search() {
    for n in 0..=16 {
        for head in 0..16 {
            let mut q = Orders::with_capacity(16);
            // Keep one anchor live while moving the head across the allocation.
            q.push_back((0, [0; 104]));
            for _ in 0..head {
                q.push_back((0, [0; 104]));
                q.pop_front();
            }
            for i in 0..n {
                if i == 0 {
                    q[0].0 = 1;
                } else {
                    q.push_back((2 * i + 1, [0; 104]));
                }
            }
            if n == 0 {
                q.pop_front();
            }
            assert_eq!(
                q.as_slices().1.len(),
                (head + n as usize).saturating_sub(16)
            );
            for key in (0..=33).chain([u64::MAX]) {
                let index = q.iter().take_while(|x| x.0 < key).count();
                let expected = if q.get(index).is_some_and(|x| x.0 == key) {
                    Ok(index)
                } else {
                    Err(index)
                };
                assert_eq!(order(&q, key), expected);
            }
        }
    }
}
