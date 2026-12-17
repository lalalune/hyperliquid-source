use node115_bridge_request_abi::*;
use std::io::{self, Write};
fn main() {
    let mut w = io::BufWriter::new(io::stdout().lock());
    for case in 0u64..12 {
        for bit in 0..=520 {
            let mut d: [u8; 32] = std::array::from_fn(|i| i as u8);
            let mut r: [u8; 33] = std::array::from_fn(|i| 100 + i as u8);
            r[0] = u8::from(case != 0);
            let head = match case {
                0..=8 => (1u64 << 63) + case.saturating_sub(1),
                9 => 0,
                10 => i64::MAX as u64,
                _ => u64::MAX,
            };
            r[8..16].copy_from_slice(&head.to_le_bytes());
            if bit < 256 {
                d[bit / 8] ^= 1 << (bit % 8);
            } else if bit < 520 {
                r[(bit - 256) / 8] ^= 1 << (bit % 8);
            }
            let mut env = [0; 66];
            let mut fmt = [0; 24];
            let mut msg = [0; 54];
            let result = WithdrawalTracker::withdrawal_conversion(
                &d,
                &r,
                |e| {
                    env = *e;
                    std::array::from_fn(|i| e[i + 2] ^ e[i + 34])
                },
                |f| {
                    fmt = *f;
                    *f
                },
                |m| {
                    msg[..m.len()].copy_from_slice(m.as_bytes());
                    m.as_bytes()[..24].try_into().unwrap()
                },
            );
            let mut out = [0xa5; 112];
            let mut recv = [0; 32];
            if let Some(frame) = result {
                let mut tracker = WithdrawalTracker::default();
                let status = tracker.process_converted_withdrawal(
                    &[0; 128],
                    &[0; 20],
                    |_| frame,
                    |x| u64::from_le_bytes(x[..8].try_into().unwrap()),
                    |_, x| {
                        recv = *x;
                        [0; 21]
                    },
                    || [7; 112],
                    (&WithdrawalHistory::new(), 0),
                    &mut out,
                );
                assert!(status.is_none() && tracker.0.is_empty());
            }
            for part in [
                &env[..],
                &fmt,
                &msg,
                &[result.is_some() as u8],
                &result.unwrap_or([0; 33]),
                &recv,
                &out,
            ] {
                w.write_all(part).unwrap();
            }
        }
    }
}
