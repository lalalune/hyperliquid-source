// SPDX-License-Identifier: MIT
use std::collections::VecDeque;
fn main() {
    for cap in [0, 1, 2, 3, 4, 5, 7, 8, 11, 16, 17] {
        for head in 0..cap.max(1) {
            for len in 0..=cap {
                let mut q = VecDeque::<usize>::with_capacity(cap);
                assert_eq!(q.capacity(), cap);
                q.extend(0..cap);
                for _ in 0..head {
                    let x = q.pop_front().unwrap();
                    q.push_back(x);
                }
                q.truncate(len);
                let (a, b) = q.as_slices();
                println!("{cap} {head} {len} {} {} {}", a.first().copied().unwrap_or(0), a.len(), b.len());
            }
        }
    }
}
