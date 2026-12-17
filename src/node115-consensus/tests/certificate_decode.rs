//! RE-008, node #115. Synthetic QC field, boundary and failure controls.
use node115_consensus::{
    SignatureReadError::{Invalid, Limit, UnexpectedEnd},
    certificate_caller::{Block, Parent, Timestamp, serialize_variant_zero},
    decode_certificate_prefix,
    nested_certificate::sigmap::SigMap,
};

fn header() -> Vec<u8> {
    let mut bytes = vec![1, 2, 3, 4, 5];
    bytes.extend(0..32);
    bytes
}

fn append_row(bytes: &mut Vec<u8>, key: u8, tag: u8) {
    bytes.extend([key; 20]);
    bytes.extend([tag; 8]);
    bytes.push(tag);
}

#[test]
fn nested_certificate_keeps_a_suffix_and_round_trips_through_the_block_writer() {
    let mut bytes = vec![250, 251, 251, 0, 252, 0, 0, 1, 0, 253];
    bytes.extend([255; 8]);
    bytes.push(42);
    bytes.extend(0..32);
    bytes.push(1);
    append_row(&mut bytes, 99, 8);
    let prefix_len = bytes.len();
    bytes.extend([77, 88]);
    let read = decode_certificate_prefix(&bytes, Some(183), 7);
    assert_eq!(read.charged, 172);
    assert_eq!(read.remaining, &[77, 88]);
    let cert = read.result.unwrap();
    assert_eq!(cert.pair, [250, 251]);
    assert_eq!([cert.f30, cert.f38, cert.f40], [65536, u64::MAX, 42]);
    assert_eq!(cert.hash, std::array::from_fn(|i| i as u8));
    let block = Block {
        address: [0; 20],
        hashes: vec![],
        timestamp: Timestamp {
            seconds: 0,
            nanos: 0,
        },
        parent: Parent::Simple(cert),
    };
    let encoded = serialize_variant_zero(&block);
    assert_eq!(&encoded[25..], &bytes[..prefix_len]);
}

#[test]
fn vector_precharge_and_partial_row_refunds() {
    let mut bytes = header();
    bytes.push(2);
    append_row(&mut bytes, 9, 7);
    append_row(&mut bytes, 1, 6);
    for (limit, charged, consumed) in [
        (7, 8, 0),
        (39, 40, 4),
        (71, 72, 5),
        (79, 80, 37),
        (80, 272, 38),
        (271, 272, 38),
    ] {
        let read = decode_certificate_prefix(&bytes, Some(limit), 0);
        assert_eq!(read.result, Err(Limit));
        assert_eq!(read.charged, charged);
        assert_eq!(read.remaining, &bytes[consumed..]);
    }
    // On the first failing row the second row is still fully reserved.
    for (end, charged, consumed, missing) in [
        (35, 72, 5, 2),
        (37, 80, 37, 1),
        (38, 196, 38, 20),
        (57, 196, 38, 1),
        (58, 228, 58, 1),
        (62, 260, 62, 1),
        (66, 261, 66, 1),
        (67, 185, 67, 20),
        (87, 217, 87, 1),
        (95, 250, 95, 1),
    ] {
        let read = decode_certificate_prefix(&bytes[..end], Some(272), 0);
        assert_eq!(
            read.result,
            Err(UnexpectedEnd {
                additional: missing
            }),
            "end {end}"
        );
        assert_eq!(read.charged, charged, "end {end}");
        assert_eq!(read.remaining, &bytes[consumed..end], "end {end}");
    }
    let read = decode_certificate_prefix(&bytes, Some(272), 0);
    assert_eq!(read.charged, 250);
    assert_eq!(read.result.unwrap().sigs.len(), 2);
}

#[test]
fn huge_counts_and_overflow_do_not_consume_a_row() {
    for count in [u64::MAX, u64::MAX / 96, u64::MAX / 96 + 1] {
        let mut bytes = header();
        bytes.push(253);
        bytes.extend(count.to_le_bytes());
        bytes.extend([1, 2]);
        let limited = decode_certificate_prefix(&bytes, Some(u64::MAX), 0);
        assert_eq!(limited.result, Err(Limit));
        assert_eq!(limited.charged, 80);
        assert_eq!(limited.remaining, &[1, 2]);
        let unlimited = decode_certificate_prefix(&bytes, None, u64::MAX);
        assert_eq!(unlimited.result, Err(UnexpectedEnd { additional: 18 }));
        assert_eq!(unlimited.charged, u64::MAX);
        assert_eq!(unlimited.remaining, &[1, 2]);
    }
}

#[test]
fn malformed_limbs_preserve_marker_specific_state() {
    let mut bytes = header();
    bytes.push(1);
    bytes.extend([0; 20]);
    bytes.extend([254; 9]);
    for (n, expected_raw, consumed) in [(8, 3, 1), (9, 2, 0)] {
        let read = decode_certificate_prefix(&bytes[..58 + n], Some(176), 0);
        assert_eq!(
            read.result,
            Err(Invalid {
                expected_raw,
                found_raw: 4
            })
        );
        assert_eq!(read.remaining, &bytes[58 + consumed..58 + n]);
        assert_eq!(read.charged, 132);
    }
}

#[test]
fn storage_and_last_row_depend_on_distinct_voters() {
    for unique in [0, 1, 19, 20, 21, 64, 65] {
        let mut bytes = header();
        bytes.push(unique + u8::from(unique > 0));
        for i in (0..unique).rev() {
            append_row(&mut bytes, i, i);
        }
        if unique > 0 {
            append_row(&mut bytes, 0, 111);
        }
        let read = decode_certificate_prefix(&bytes, None, 5);
        assert_eq!(read.charged, 5);
        assert!(read.remaining.is_empty());
        let map = read.result.unwrap().sigs;
        assert_eq!(matches!(map, SigMap::Tree(_)), unique > 64);
        assert_eq!(map.len(), unique as usize);
        for (index, (key, sig)) in map.entries().into_iter().enumerate() {
            let tag = if index == 0 { 111 } else { index as u8 };
            assert_eq!(*key, [index as u8; 20]);
            assert_eq!(sig[64], tag);
            for chunk in sig[..64].chunks_exact(8) {
                assert_eq!(chunk, u64::from(tag).to_le_bytes());
            }
        }
    }
}

#[test]
fn optional_certificate_consumes_exactly_one_discriminant() {
    use node115_consensus::{
        OptionalCertificateError::{InvalidTag, Read},
        decode_optional_certificate_prefix as read,
    };
    for tag in 0..=255 {
        let bytes = [tag, 77];
        let got = read(&bytes, Some(1), 0);
        if tag == 1 {
            assert_eq!(got.result, Err(Read(Limit)));
            assert_eq!(got.charged, 9);
        } else {
            assert_eq!(
                got.result,
                if tag == 0 {
                    Ok(None)
                } else {
                    Err(InvalidTag(tag))
                }
            );
            assert_eq!(got.charged, 1);
        }
        assert_eq!(got.remaining, &[77]);
    }
    let overflow = read(&[0], Some(u64::MAX), u64::MAX);
    assert_eq!(overflow.result, Err(Read(Limit)));
    assert_eq!(overflow.remaining, &[0]);
    assert_eq!(overflow.charged, u64::MAX);
    let empty = read(&[], Some(1), 0);
    assert_eq!(empty.result, Err(Read(UnexpectedEnd { additional: 1 })));
    assert_eq!(empty.charged, 1);

    let mut bytes = vec![1];
    bytes.extend(header());
    bytes.extend([0, 42]);
    let result = read(&bytes, Some(81), 0);
    assert_eq!(
        result.result.unwrap(),
        Some(
            decode_certificate_prefix(&bytes[1..], Some(81), 1)
                .result
                .unwrap()
        )
    );
    assert_eq!(result.remaining, &[42]);
    assert_eq!(result.charged, 81);
}
