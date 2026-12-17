use bincode_fork::{DecoderImpl, SliceReader, de::BlockWire, standard};
use node115_client_block_success::decode_payload_prefix_metered;
use node115_daycount_date::node115_date_from_ce_days;

fn main() {
    let mut counts = [0usize; 2];
    for tag in [0, 1, 2, 251, 255] {
        for timeout in [false, true] {
            let mut data = vec![1];
            data.extend([0; 71]);
            data.push(tag);
            if tag == 1 {
                data.extend([7; 9]);
                data.extend([8; 20]);
                data.extend([0, 1, 0, timeout as u8]);
                if timeout {
                    data.push(3);
                }
                data.extend([0; 38]);
                if timeout {
                    data.extend([0, 1]);
                    data.extend([0; 38]);
                }
                data.extend([253]);
                data.extend(u64::MAX.to_le_bytes());
                data.extend([0; 4]);
                data.extend([9; 32]);
                data.push(1);
                data.extend([10; 20]);
                data.extend([11; 9]);
            }
            data.extend([0, 255]);
            for cut in 1..=data.len() {
                for limit in 24..=800 {
                    let outer = decode_payload_prefix_metered(&data[..cut], Some(limit), 0);
                    let mut d = DecoderImpl::with_initial_bytes_read(
                        SliceReader::new(&data[1..cut]),
                        standard().with_limit_bytes(limit),
                        8,
                    );
                    let r = BlockWire::decode_with_calendar(&mut d, |day| {
                        node115_date_from_ce_days(day)
                    })
                    .and_then(|b| {
                        d.read_u64()?;
                        Ok(b)
                    });
                    assert_eq!(
                        outer.result.is_ok(),
                        r.is_ok(),
                        "tag={tag} cut={cut} limit={limit}"
                    );
                    assert_eq!(outer.charged, d.bytes_read());
                    assert_eq!(outer.remaining, d.reader().remaining());
                    counts[r.is_ok() as usize] += 1;
                    if let Ok(b) = r {
                        let clients = outer.result.unwrap();
                        let rhs = &clients[0].block;
                        assert_eq!(b.commit_proof.is_some(), rhs.commit_proof.is_some());
                        if let Some(p) = b.commit_proof {
                            let q = rhs.commit_proof.as_ref().unwrap();
                            assert_eq!(p.signature.limbs, q.signature.limbs);
                            assert_eq!(p.header.address, q.header.address);
                            assert_eq!(p.header.packed_date, q.header.timestamp.packed_date);
                            assert_eq!(p.quorum.fields, q.quorum_certificate.fields);
                            assert_eq!(p.quorum.hash, q.quorum_certificate.hash);
                            assert_eq!(p.quorum.votes[0].0, q.quorum_certificate.votes[0].signer);
                            assert_eq!(
                                p.quorum.votes[0].1.limbs,
                                q.quorum_certificate.votes[0].signature.limbs
                            );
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
