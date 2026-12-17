//! Node #115 target-grounded and adversarial tests for `node115-gossip-address-vector`
//! (`RE-005-gossip-address-vector-115`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_gossip_address_vector::{Error, ReadError, Record, decode_prefix};

fn push_element(out: &mut Vec<u8>, tag: u8, ip: [u8; 4], flag: u8, val: u64) {
    out.push(tag);
    out.extend_from_slice(&ip);
    out.push(flag);
    if val < 251 {
        out.push(val as u8);
    } else if val <= u16::MAX as u64 {
        out.push(251);
        out.extend_from_slice(&(val as u16).to_le_bytes());
    } else if val <= u32::MAX as u64 {
        out.push(252);
        out.extend_from_slice(&(val as u32).to_le_bytes());
    } else {
        out.push(253);
        out.extend_from_slice(&val.to_le_bytes());
    }
}

#[test]
fn record_layout_is_24_bytes_and_empty_vector_decodes() {
    assert_eq!(std::mem::size_of::<Record>(), 24);

    let out = decode_prefix(&[0, 0xaa, 0xbb], Some(8), 0);
    assert_eq!(out.result, Ok(Vec::new()));
    assert_eq!(out.remaining, &[0xaa, 0xbb]);
    assert_eq!(out.charged, 8);
}

#[test]
fn decodes_multi_element_vector_with_exact_charge_and_refund_accounting() {
    let mut input = vec![2u8];
    push_element(&mut input, 0, [10, 0, 0, 1], 0, 250);
    push_element(&mut input, 0, [192, 168, 1, 254], 1, 0x0102_0304_0506_0708);
    input.extend_from_slice(&[0xde, 0xad]);

    // Peak charge = initial(0) + count(8) + bulk(2 * 24) = 56.
    // After 2 elements: 56 + 2 * (-24 + 4 + 1 + 8) = 56 - 22 = 34.
    let out = decode_prefix(&input, Some(56), 0);
    assert_eq!(
        out.result,
        Ok(vec![
            Record {
                fixed: u64::from(u32::from_le_bytes([10, 0, 0, 1])),
                value: 250,
                flag: false,
            },
            Record {
                fixed: u64::from(u32::from_le_bytes([192, 168, 1, 254])),
                value: 0x0102_0304_0506_0708,
                flag: true,
            },
        ])
    );
    assert_eq!(out.remaining, &[0xde, 0xad]);
    assert_eq!(out.charged, 34);

    // 1 byte under peak bulk reservation (55 < 56) rejects before element loop.
    let rejected = decode_prefix(&input, Some(55), 0);
    assert_eq!(rejected.result, Err(Error::Read(ReadError::Limit)));
    assert_eq!(rejected.charged, 56);
    assert_eq!(rejected.remaining, &input[1..]);
}

#[test]
fn huge_vector_count_triggers_mul_overflow_limit_without_allocating() {
    // n = u64::MAX / 24 + 1 overflows n * 24 before any Vec reservation.
    let n = (u64::MAX / 24) + 1;
    let mut input = vec![253];
    input.extend_from_slice(&n.to_le_bytes());

    let out = decode_prefix(&input, Some(u64::MAX), 0);
    assert_eq!(out.result, Err(Error::Read(ReadError::Limit)));
    assert_eq!(out.charged, 8);
    assert_eq!(out.remaining, &[]);
}

#[test]
fn rejects_nonzero_inner_variant_and_invalid_bool_and_truncations() {
    // Non-zero NodeIp tag = 1.
    let mut bad_tag = vec![1];
    push_element(&mut bad_tag, 1, [1, 2, 3, 4], 0, 0);
    let out_tag = decode_prefix(&bad_tag, Some(100), 0);
    assert_eq!(out_tag.result, Err(Error::InvalidVariant(1)));

    // Truncated 4-byte fixed IP field (only 2 bytes available).
    let trunc_ip = decode_prefix(&[1, 0, 0x0a, 0x0b], None, 0);
    assert_eq!(
        trunc_ip.result,
        Err(Error::Read(ReadError::UnexpectedEnd { additional: 2 }))
    );
    assert_eq!(trunc_ip.remaining, &[0x0a, 0x0b]);

    // Missing bool byte after 4-byte IP.
    let trunc_bool = decode_prefix(&[1, 0, 1, 2, 3, 4], None, 0);
    assert_eq!(
        trunc_bool.result,
        Err(Error::Read(ReadError::UnexpectedEnd { additional: 1 }))
    );

    // Invalid bool byte (2..=255) consumes the byte and fails.
    for bad in [2u8, 127, 255] {
        let mut input = vec![1, 0, 1, 2, 3, 4, bad, 9];
        let out = decode_prefix(&input, None, 0);
        assert_eq!(out.result, Err(Error::InvalidBool));
        assert_eq!(out.remaining, &[9]);
        input[6] = 1;
        assert!(decode_prefix(&input, None, 0).result.is_ok());
    }
}

#[test]
fn scalar_value_invalid_marker_projects_expected_raw_five() {
    // Count invalid marker uses base reader (field5 = false).
    let bad_count = decode_prefix(&[254, 0, 0, 0, 0, 0, 0, 0, 0], Some(100), 0);
    assert!(matches!(
        bad_count.result,
        Err(Error::Read(ReadError::Invalid { found_raw: 4, .. }))
    ));

    // Element value invalid marker projects expected_raw = 5 (field5 = true).
    let bad_val = decode_prefix(&[1, 0, 1, 2, 3, 4, 1, 255, 0, 0, 0, 0, 0, 0, 0, 0], Some(100), 0);
    assert_eq!(
        bad_val.result,
        Err(Error::Read(ReadError::Invalid {
            expected_raw: 5,
            found_raw: 12,
        }))
    );
}
