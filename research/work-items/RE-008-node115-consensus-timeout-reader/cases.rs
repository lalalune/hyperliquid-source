use bincode_fork::{Configuration, DecodeError, DecoderImpl, SliceReader};
use node115_consensus::{decode_timeout_certificate_prefix, SignatureReadError};
use qc::{Signature, Signers, Votes};

fn check(input: &[u8], limit: Option<usize>, initial: usize) {
    let mut d = DecoderImpl {
        reader: SliceReader { slice: input },
        config: Configuration { limit },
        bytes_read: initial,
    };
    let model = decode_timeout_certificate_prefix(input, limit.map(|n| n as u64), initial as u64);
    let result = qc::timeout(&mut d);
    assert_eq!(model.charged, d.bytes_read as u64);
    assert_eq!(model.remaining, d.reader.slice);
    assert_eq!(model.remaining.as_ptr(), d.reader.slice.as_ptr());
    match result {
        Err(e) => {
            let expected = match e {
                DecodeError::LimitExceeded => SignatureReadError::Limit,
                DecodeError::UnexpectedEnd { additional } => SignatureReadError::UnexpectedEnd {
                    additional: additional as u64,
                },
                DecodeError::InvalidIntegerType { expected, found } => {
                    SignatureReadError::Invalid {
                        expected_raw: expected as u8,
                        found_raw: found as u8,
                    }
                }
                other => panic!("{other:?}"),
            };
            assert_eq!(model.result.unwrap_err(), expected);
        }
        Ok(tc) => {
            let got = model.result.unwrap();
            assert_eq!(got.round, tc.round);
            let a = got.high_qc;
            let b = tc.high_qc;
            assert_eq!(a.pair, [b.pair.0, b.pair.1]);
            assert_eq!((a.f30, a.f38, a.f40, a.hash), (b.f30, b.f38, b.f40, b.hash));
            let rows: Vec<_> = match b.sigs {
                Votes::Ring(v) => v.into_iter().collect(),
                Votes::Tree(t) => t.into_iter().collect(),
            };
            assert_eq!(a.sigs.len(), rows.len());
            for ((key, sig), (addr, bytes)) in rows.into_iter().zip(a.sigs.entries()) {
                assert_eq!(key, *addr);
                signature(sig, bytes);
            }
            let entries: Vec<_> = match tc.signers {
                Signers::Ring(rows) => {
                    assert!(rows.len() <= 64);
                    rows.into_iter().collect()
                }
                Signers::Tree(tree) => {
                    assert!(tree.len() > 64);
                    tree.into_iter().collect()
                }
            };
            assert_eq!(got.signatures.len(), entries.len());
            for (row, (key, (round, sig))) in got.signatures.iter().zip(entries) {
                assert_eq!(row.signer, key);
                assert_eq!(row.high_qc_round, round);
                signature(sig, &row.signature);
            }
        }
    }
}

fn signature(sig: Signature, bytes: &[u8; 65]) {
    for (n, chunk) in sig.r.into_iter().chain(sig.s).zip(bytes.chunks_exact(8)) {
        assert_eq!(n.to_le_bytes(), chunk);
    }
    assert_eq!(sig.v, bytes[64]);
}

fn wire(n: u8) -> Vec<u8> {
    let mut x = vec![9, 1, 2, 3, 4, 5];
    x.extend(0..32);
    x.push(1);
    x.extend([99; 20]);
    x.extend(1..=9);
    x.push(n);
    for k in 0..n {
        x.extend([k.wrapping_mul(23) % 67; 20]);
        x.push(k);
        x.extend(1..=8);
        x.push(k.wrapping_add(100));
    }
    x
}

#[test]
fn prefixes_and_limits() {
    let x = wire(2);
    assert_eq!(x.len(), 129);
    for end in 0..=x.len() {
        for limit in 0..=395 {
            check(&x[..end], Some(limit), 3);
        }
        check(&x[..end], None, usize::MAX);
    }
}

#[test]
fn marked_integers_and_overflows() {
    let x = wire(1);
    // Both sides of the scalar reader's 8/9 byte lookahead boundary.
    for pos in [0, 1, 38, 59, 68, 89, 90, 94] {
        for tag in 250..=255 {
            for count in 0..=12 {
                let mut trial = x[..pos].to_vec();
                trial.push(tag);
                trial.extend(0..count);
                check(&trial, Some(4096), 11);
                check(&trial, None, 19);
            }
        }
    }
    for n in [u64::MAX / 104, u64::MAX / 104 + 1, u64::MAX] {
        let mut trial = x[..68].to_vec();
        trial.push(253);
        trial.extend(n.to_le_bytes());
        trial.extend([1, 2]);
        check(&trial, Some(usize::MAX), 0);
        check(&trial, None, usize::MAX);
    }
}

#[test]
fn short_long_and_repeated_keys() {
    for n in [0, 1, 19, 20, 21, 64, 65, 67, 68, 100, 250] {
        let mut x = wire(n);
        x.extend([1, 45, 88]);
        check(&x, None, 15);
        check(&x, Some(usize::MAX), 15);
    }
}
