use std::collections::VecDeque;
#[no_mangle]
pub fn lower(queue: &VecDeque<[u64; 3]>, key: &u64) -> usize {
    queue.partition_point(|entry| entry[0] < *key)
}
#[no_mangle]
pub fn upper(queue: &VecDeque<[u64; 3]>, key: &u64) -> usize {
    queue.partition_point(|entry| entry[0] <= *key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_ring_splits_and_duplicate_runs() {
        let keys = [0, 0, 3, 5, 5, 5, u64::MAX, u64::MAX];
        for len in 0..=keys.len() {
            for shift in 0..keys.len() {
                let mut queue = VecDeque::with_capacity(keys.len());
                for _ in 0..shift {
                    queue.push_back([0; 3]);
                    queue.pop_front();
                }
                for (i, &key) in keys[..len].iter().enumerate() {
                    queue.push_back([key, !key, i as u64]);
                }
                assert_eq!(queue.as_slices().0.len(), len.min(keys.len() - shift));
                for k in [0, 1, 3, 4, 5, 6, u64::MAX - 1, u64::MAX] {
                    assert_eq!(
                        lower(&queue, &k),
                        keys[..len].iter().filter(|&&x| x < k).count()
                    );
                    assert_eq!(
                        upper(&queue, &k),
                        keys[..len].iter().filter(|&&x| x <= k).count()
                    );
                }
            }
        }
    }
}
