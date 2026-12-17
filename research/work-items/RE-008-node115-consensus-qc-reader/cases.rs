//! Compare the complete independently compiled Rust caller with the public
//! consensus model on synthetic inputs. Neither side invokes the artifact.
use bincode_fork::{Configuration, DecodeError, DecoderImpl, SliceReader};
use node115_consensus::{
    decode_certificate_prefix, nested_certificate::sigmap::SigMap, SignatureReadError as Error,
};
use qc::{Signature, Votes};

fn check(input: &[u8], limit: Option<usize>, charged: usize) {
    let mut d = DecoderImpl {
        reader: SliceReader { slice: input },
        config: Configuration { limit },
        bytes_read: charged,
    };
    let model = decode_certificate_prefix(input, limit.map(|n| n as u64), charged as u64);
    let result = qc::decode(&mut d);
    assert_eq!(model.charged, d.bytes_read as u64);
    assert_eq!(model.remaining, d.reader.slice);
    match result {
        Err(e) => {
            let expected = match e {
                DecodeError::LimitExceeded => Error::Limit,
                DecodeError::UnexpectedEnd { additional } => Error::UnexpectedEnd {
                    additional: additional as u64,
                },
                DecodeError::InvalidIntegerType { expected, found } => Error::Invalid {
                    expected_raw: expected as u8,
                    found_raw: found as u8,
                },
                other => panic!("{other:?}"),
            };
            assert_eq!(model.result.unwrap_err(), expected);
        }
        Ok(cert) => {
            let got = model.result.unwrap();
            assert_eq!(got.pair, [cert.pair.0, cert.pair.1]);
            assert_eq!(
                (got.f30, got.f38, got.f40, got.hash),
                (cert.f30, cert.f38, cert.f40, cert.hash)
            );
            let entries: Vec<_> = match cert.sigs {
                Votes::Ring(v) => {
                    assert!(matches!(got.sigs, SigMap::Ring { .. }));
                    v.into_iter().collect()
                }
                Votes::Tree(t) => {
                    assert!(matches!(got.sigs, SigMap::Tree(_)));
                    t.into_iter().collect()
                }
            };
            assert_eq!(entries.len(), got.sigs.len());
            for ((key, Signature { r, s, v }), (a, b)) in
                entries.into_iter().zip(got.sigs.entries())
            {
                assert_eq!(&key, a);
                for (n, chunk) in r.into_iter().chain(s).zip(b.chunks_exact(8)) {
                    assert_eq!(n.to_le_bytes(), chunk);
                }
                assert_eq!(v, b[64]);
            }
        }
    }
}

fn wire(rows: u8) -> Vec<u8> {
    let mut x = vec![0, 1, 2, 3, 4];
    x.extend(0..32);
    x.push(rows);
    for i in 0..rows {
        x.extend([i % 65; 20]);
        x.extend([i; 8]);
        x.push(255 - i);
    }
    x
}

#[test]
fn every_limit_and_truncation() {
    let x = wire(2);
    for n in 0..=x.len() {
        for limit in 0..=276 {
            check(&x[..n], Some(limit), 3);
        }
        check(&x[..n], None, usize::MAX);
    }
}

#[test]
fn discriminants_and_short_payloads() {
    for pos in [0, 1, 2, 3, 4, 37, 58, 59, 60, 61, 62, 63, 64, 65] {
        for marker in 250..=255 {
            for len in 1..=10 {
                let mut x = wire(2);
                x[pos] = marker;
                check(&x[..pos + len], Some(300), 0);
                check(&x[..pos + len], None, 5);
            }
        }
    }
}

#[test]
fn normalization_and_overflow() {
    for n in [0, 1, 20, 21, 64, 65, 66, 130] {
        let mut x = wire(n);
        x.extend([0xab; 13]);
        for (limit, charged) in [
            (None, 0),
            (Some(usize::MAX), usize::MAX - 79),
            (Some(usize::MAX), 0),
        ] {
            check(&x, limit, charged);
        }
    }
    for count in [usize::MAX, usize::MAX / 96, usize::MAX / 96 + 1] {
        let mut x = wire(0);
        x[37] = 253;
        x.extend(count.to_le_bytes());
        check(&x, Some(usize::MAX), 0);
        check(&x, None, usize::MAX);
    }
}
