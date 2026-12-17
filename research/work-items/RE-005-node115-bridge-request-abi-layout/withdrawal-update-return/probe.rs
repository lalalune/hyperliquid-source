use node115_bridge_request_abi::{WithdrawalInputs, WithdrawalKeys};
use std::io::{Read, Write};
fn main() {
    let mut bytes = vec![];
    std::io::stdin().read_to_end(&mut bytes).unwrap();
    let mut out = std::io::stdout().lock();
    for case in bytes.chunks_exact(3) {
        let mut rows = (0..case[0])
            .map(|j| {
                let k = 2 * j + 1;
                (
                    [k; 32],
                    core::array::from_fn(|w| {
                        u64::from_le_bytes(core::array::from_fn(|i| {
                            k.wrapping_add((w * 8 + i) as u8)
                        }))
                    }),
                )
            })
            .collect();
        let mut input = WithdrawalInputs {
            keys: WithdrawalKeys::from_caller(&[0; 128]).unwrap(),
            tagged: [case[1]; 33],
            auxiliary: [0xfe; 72],
        };
        input.tagged[0] = 1;
        let mut buf = [case[2]; 80];
        let done = input.update_ring(&mut rows).unwrap().write_return(&mut buf);
        out.write_all(&[done as u8]).unwrap();
        out.write_all(&buf).unwrap();
    }
}
