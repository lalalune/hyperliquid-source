use node115_bridge_request_abi::*;
use std::io::{self, Write};
fn main() {
    let mut w = io::BufWriter::new(io::stdout().lock());
    for case in 0..6 {
        for bit in 0..=840 {
            let mut input: [u8; 128] = std::array::from_fn(|i| i as u8);
            let mut frame: [u8; 33] = std::array::from_fn(|i| (i + 130) as u8);
            frame[0] = if case == 1 { 1 } else { 0 };
            if bit < 264 {
                frame[bit / 8] ^= 1 << (bit % 8);
            } else if bit < 840 {
                input[16 + (bit - 264) / 8] ^= 1 << (bit % 8);
            }
            if case == 0 {
                input[..8].copy_from_slice(&WITHDRAWAL_LIMIT.to_le_bytes());
            }
            let mut tracker = WithdrawalTracker::default();
            let mut out = [0xa5; 112];
            let mut encoded = [0; 224];
            let mut err = [0; 24];
            let mut args = [0; 104];
            let mut later = false;
            let result = tracker.process_converted_withdrawal(
                &input,
                &[2; 20],
                |abi| {
                    encoded = *abi;
                    frame
                },
                |e| {
                    err = e;
                    u64::from_le_bytes(e[16..].try_into().unwrap())
                },
                |aux, word| {
                    args[..72].copy_from_slice(aux);
                    args[72..].copy_from_slice(word);
                    let mut r = [2; 21];
                    if case == 2 {
                        r[0] = 1;
                    }
                    if case == 3 {
                        r[20] = 3;
                    }
                    r
                },
                || {
                    later = true;
                    let mut r = [4; 112];
                    if case == 5 {
                        r[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
                    }
                    r
                },
                (&WithdrawalHistory::new(), 0),
                &mut out,
            );
            assert!(result.is_none() && tracker.0.is_empty());
            for part in [&encoded[..], &err, &args, &[later as u8], &out] {
                w.write_all(part).unwrap();
            }
        }
    }
}
