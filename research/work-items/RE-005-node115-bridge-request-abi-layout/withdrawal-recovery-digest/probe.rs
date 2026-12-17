use node115_bridge_request_abi::*;
use std::io::{self, Read, Write};
#[path="../../../../src/node115-nested-certificate-decision/src/keccak.rs"]
#[rustfmt::skip]
mod keccak;

fn main() {
    let mut buf = Vec::new();
    io::stdin().read_to_end(&mut buf).unwrap();
    let mut w = io::BufWriter::new(io::stdout().lock());
    for row in buf.chunks_exact(149) {
        let mut out = [0xa5; 112];
        let mut recovery = [0; 32];
        let mut tracker = WithdrawalTracker::default();
        let result = tracker.process_converted_withdrawal(
            row[..128].try_into().unwrap(),
            &[0; 20],
            |encoded| {
                WithdrawalTracker::withdrawal_digest_reply(
                    encoded,
                    row[128..148].try_into().unwrap(),
                    row[148],
                    |bytes| {
                        let hash = keccak::keccak256(bytes);
                        w.write_all(&hash).unwrap();
                        hash
                    },
                )
            },
            |_| unreachable!(),
            |signature, digest| {
                assert_eq!(signature, &row[16..88]);
                assert_ne!(digest, &[0; 32]);
                recovery = *digest;
                let mut reply = [0; 21];
                reply[0] = 1;
                reply[8..16].copy_from_slice(&digest[..8]);
                reply
            },
            || unreachable!(),
            (&WithdrawalHistory::new(), 0),
            &mut out,
        );
        assert!(result.is_none() && tracker.0.is_empty());
        w.write_all(&recovery).unwrap();
        w.write_all(&out).unwrap();
    }
}
