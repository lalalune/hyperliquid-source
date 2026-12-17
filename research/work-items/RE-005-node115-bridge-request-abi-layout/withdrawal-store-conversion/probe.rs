use node115_bridge_request_abi::{
    WithdrawalInputs, WithdrawalKeys, WithdrawalRow, WithdrawalStore::*,
};
use std::{
    collections::VecDeque,
    io::{Read, Write},
};
fn main() {
    let mut bytes = vec![];
    std::io::stdin().read_to_end(&mut bytes).unwrap();
    let mut out = std::io::stdout().lock();
    for case in bytes.chunks_exact(4) {
        let [tree, n, head, q]: [u8; 4] = case.try_into().unwrap();
        let mut rows = VecDeque::<WithdrawalRow>::with_capacity(n.into());
        for _ in 0..head {
            rows.push_back(([0; 32], [0; 9]));
            rows.pop_front();
        }
        for j in 0..n {
            let k = 2 * j + 1;
            rows.push_back((
                [k; 32],
                core::array::from_fn(|w| {
                    u64::from_le_bytes(core::array::from_fn(|i| k.wrapping_add((w * 8 + i) as u8)))
                }),
            ));
        }
        assert_eq!(rows.as_slices().1.len(), head as usize);
        let mut store = if tree == 1 {
            Tree(rows.into_iter().collect())
        } else {
            Ring(rows)
        };
        let mut input = WithdrawalInputs {
            keys: WithdrawalKeys::from_caller(&[0; 128]).unwrap(),
            tagged: [q; 33],
            auxiliary: core::array::from_fn(|j| j as u8),
        };
        input.tagged[0] = 1;
        let mut buf = [0xaa; 80];
        assert!(input.update_store(&mut store, &mut buf));
        out.write_all(&[matches!(store, Tree(_)) as u8]).unwrap();
        out.write_all(&buf).unwrap();
        let after = match store {
            Ring(r) => r,
            Tree(t) => t.into_iter().collect(),
        };
        for (key, words) in after {
            out.write_all(&key).unwrap();
            for w in words {
                out.write_all(&w.to_le_bytes()).unwrap();
            }
        }
    }
}
