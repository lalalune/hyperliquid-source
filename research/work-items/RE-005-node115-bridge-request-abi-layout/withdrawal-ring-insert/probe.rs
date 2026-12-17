use node115_bridge_request_abi::{RingUpdate, WithdrawalInputs, WithdrawalKeys, WithdrawalRow};
use std::collections::VecDeque;
use std::io::{Read, Write};

fn main() {
    let mut data = Vec::new();
    std::io::stdin().read_to_end(&mut data).unwrap();
    let mut out = std::io::stdout().lock();
    for case in data.chunks_exact(4) {
        let [cap, head, len, query]: [u8; 4] = case.try_into().unwrap();
        let mut rows = VecDeque::<WithdrawalRow>::with_capacity(cap.into());
        assert_eq!(rows.capacity(), usize::from(cap));
        for _ in 0..head {
            rows.push_back(([0; 32], [0; 9]));
            rows.pop_front();
        }
        for j in 0..len {
            let mut key = [0; 32];
            key[31] = 2 * j + 1;
            rows.push_back((key, [u64::from(j) + 1; 9]));
        }
        assert_eq!(rows.as_slices().0.len(), usize::from(len.min(cap - head)));
        let mut request = WithdrawalInputs {
            keys: WithdrawalKeys::from_caller(&[0; 128]).unwrap(),
            tagged: [0; 33],
            auxiliary: core::array::from_fn(|i| i as u8),
        };
        request.tagged[0] = 1;
        request.tagged[32] = query;
        match request.update_ring(&mut rows).unwrap() {
            RingUpdate::NeedsConversion => out.write_all(&[2, 0]).unwrap(),
            RingUpdate::Inserted(i) => out.write_all(&[1, i as u8]).unwrap(),
            RingUpdate::Replaced { index, previous } => {
                out.write_all(&[0, index as u8]).unwrap();
                out.write_all(&previous).unwrap();
            }
        }
        if len < cap {
            out.write_all(&[rows.as_slices().0.len() as u8]).unwrap();
        }
        for (key, words) in rows {
            out.write_all(&key).unwrap();
            for word in words {
                out.write_all(&word.to_le_bytes()).unwrap();
            }
        }
    }
}
