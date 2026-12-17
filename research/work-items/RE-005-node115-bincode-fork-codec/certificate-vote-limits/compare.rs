use bincode_fork::{Decode, DecoderImpl, SliceReader, de::TimeoutWire, standard};
use node115_client_block_success::decode_payload_prefix_metered;

fn main() {
    // One minimal client through its timeout parent discriminant.
    let mut data = vec![0; 34];
    data[0] = 1;
    data[33] = 1;
    let start = data.len();
    data.extend([8, 1, 2, 3, 4, 5]);
    data.extend([7; 32]);
    data.push(2);
    for signer in [9, 3] {
        data.extend([signer; 20]);
        data.extend([1, 2, 3, 4, 5, 6, 7, 8, 255]);
    }
    data.push(1);
    data.extend([4; 20]);
    data.extend([251, 5, 0, 8, 7, 6, 5, 4, 3, 2, 1, 254]);
    let end = data.len();
    data.extend([0, 0, 0, 99]); // No extra QC, no proof, no attachments, suffix.
    let mut failures = 0;
    let mut successes = 0;
    for cut in (start..end).chain([data.len()]) {
        for limit in 117..=500 {
            let outer = decode_payload_prefix_metered(&data[..cut], Some(limit), 0);
            let mut d = DecoderImpl::with_initial_bytes_read(
                SliceReader::new(&data[start..cut]),
                standard().with_limit_bytes(limit),
                117,
            );
            let inner = TimeoutWire::decode(&mut d);
            assert_eq!(
                outer.result.is_ok(),
                inner.is_ok(),
                "cut={cut} limit={limit}"
            );
            if inner.is_ok() {
                successes += 1;
                assert_eq!(outer.remaining, &[99]);
                assert_eq!(d.reader().remaining(), &[0, 0, 0, 99]);
                assert_eq!(outer.charged, d.bytes_read() + 10);
            } else {
                failures += 1;
                assert_eq!(outer.charged, d.bytes_read(), "cut={cut} limit={limit}");
                assert_eq!(outer.remaining, d.reader().remaining());
            }
        }
    }
    println!(
        "successes={successes} failures={failures} total={}",
        successes + failures
    );
    assert!(successes > 0);
}
