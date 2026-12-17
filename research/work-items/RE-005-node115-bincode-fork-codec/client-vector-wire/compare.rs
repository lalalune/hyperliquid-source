use bincode_fork::{DecoderImpl, SliceReader, de::ClientWire, standard};
use node115_client_block_success::decode_payload_prefix_metered;
use node115_daycount_date::node115_date_from_ce_days;

fn main() {
    let mut counts = [0usize; 2];
    for n in 0..=3 {
        for proof in [false, true] {
            let mut data = vec![251, n, 0];
            for i in 0..n {
                data.extend([i; 9]);
                data.extend([0; 62]);
                data.push(proof as u8);
                if proof {
                    data.extend([0; 109]);
                }
                data.push(i + 1);
                for j in 0..=i {
                    data.extend([j; 32]);
                    data.extend([252, 4, 0, 0, 0, 251, 253, 254, 255]);
                }
            }
            data.push(127);
            for cut in 0..=data.len() {
                for limit in (1..=2100).step_by(5) {
                    let initial = 13;
                    let outer = decode_payload_prefix_metered(&data[..cut], Some(limit), initial);
                    let mut d = DecoderImpl::with_initial_bytes_read(
                        SliceReader::new(&data[..cut]),
                        standard().with_limit_bytes(limit),
                        initial,
                    );
                    let r = ClientWire::decode_payload_with_calendar(&mut d, |day| {
                        node115_date_from_ce_days(day)
                    });
                    assert_eq!(
                        outer.result.is_ok(),
                        r.is_ok(),
                        "n={n} cut={cut} limit={limit}"
                    );
                    assert_eq!(outer.charged, d.bytes_read());
                    assert_eq!(outer.remaining, d.reader().remaining());
                    counts[r.is_ok() as usize] += 1;
                    if let Ok(rows) = r {
                        let clients = outer.result.unwrap();
                        assert_eq!(clients.len(), rows.len());
                        for (l, r) in rows.iter().zip(clients) {
                            assert_eq!(l.block.signature.limbs, r.block.signature.limbs);
                            assert_eq!(
                                l.block.commit_proof.is_some(),
                                r.block.commit_proof.is_some()
                            );
                            assert_eq!(l.attachments.len(), r.attachments.len());
                            for (a, b) in l.attachments.iter().zip(r.attachments) {
                                assert_eq!(a.id, b.hash);
                                assert_eq!(&*a.bytes, b.bytes.as_slice());
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(counts[1] > 0);
    println!(
        "errors={} successes={} total={}",
        counts[0],
        counts[1],
        counts.iter().sum::<usize>()
    );
}
