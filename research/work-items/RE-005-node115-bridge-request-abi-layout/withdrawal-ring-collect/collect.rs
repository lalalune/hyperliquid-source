use node115_bridge_request_abi::WithdrawalRow;
use std::collections::vec_deque::IntoIter;

#[no_mangle]
pub fn collect_rows(rows: IntoIter<WithdrawalRow>) -> Vec<WithdrawalRow> {
    rows.collect()
}

#[cfg(probe)]
fn main() {
    use std::{collections::VecDeque, io::Write};
    let mut out = std::io::stdout().lock();
    for cap in [0, 1, 7, 21, 63, 64, 65, 79] {
        for head in 0..cap.max(1) {
            for len in 0..=cap {
                let mut ring = VecDeque::with_capacity(cap);
                for _ in 0..head {
                    ring.push_back(([0; 32], [0; 9]));
                    ring.pop_front();
                }
                for j in 0..len {
                    let slot = (head + j) % cap;
                    let lane = |i: usize| (slot * 73 + i * 19) as u8;
                    ring.push_back((
                        core::array::from_fn(lane),
                        core::array::from_fn(|w| {
                            u64::from_le_bytes(core::array::from_fn(|i| lane(32 + 8 * w + i)))
                        }),
                    ));
                }
                assert_eq!(ring.as_slices().0.len(), len.min(cap - head));
                let rows = collect_rows(ring.into_iter());
                assert_eq!((rows.capacity(), rows.len()), (len, len));
                for (key, words) in rows {
                    out.write_all(&key).unwrap();
                    for w in words {
                        out.write_all(&w.to_le_bytes()).unwrap();
                    }
                }
            }
        }
    }
}
