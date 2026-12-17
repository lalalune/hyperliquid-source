//! Boundary and corruption checks for the recovered `Vec<T>` decoder.
//! Expectations come from the #115 bodies compared in
//! `research/work-items/RE-005-node115-bincode-vec-decode`: the instruction
//! order of the limit charge, the 1 MiB reservation bound and the unchanged
//! propagation of the first element error.
use bincode_fork::*;

type D<'a> = DecoderImpl<SliceReader<'a>, Configuration>;

fn decoder(bytes: &[u8], limit: Option<usize>) -> D<'_> {
    DecoderImpl { reader: SliceReader { slice: bytes }, config: Configuration { limit }, bytes_read: 0 }
}

fn word(d: &mut D<'_>) -> Result<[u8; 32], DecodeError> {
    decode_u8_array::<32, _>(d)
}

fn wire(count: u64, elements: usize) -> Vec<u8> {
    let mut out = Vec::new();
    match count {
        0..=250 => out.push(count as u8),
        251..=0xffff => {
            out.push(251);
            out.extend_from_slice(&(count as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(252);
            out.extend_from_slice(&(count as u32).to_le_bytes());
        }
        _ => {
            out.push(253);
            out.extend_from_slice(&count.to_le_bytes());
        }
    }
    for i in 0..elements {
        out.extend_from_slice(&[i as u8; 32]);
    }
    out
}

#[test]
fn decodes_prefixed_elements_in_order() {
    let bytes = wire(3, 3);
    let mut d = decoder(&bytes, None);
    let v = decode_vec_with(&mut d, word as ElementDecoder<_, _>).unwrap();
    assert_eq!(v, vec![[0u8; 32], [1u8; 32], [2u8; 32]]);
    assert!(d.reader.slice.is_empty());
    assert_eq!(d.bytes_read, 0, "no limit, no accounting");
}

#[test]
fn empty_vector_reads_only_the_prefix() {
    let bytes = wire(0, 0);
    let mut d = decoder(&bytes, Some(8));
    let v = decode_vec_with(&mut d, word as ElementDecoder<_, _>).unwrap();
    assert!(v.is_empty());
    assert_eq!(v.capacity(), 0);
    assert_eq!(d.bytes_read, 8, "the u64 prefix is charged as eight bytes");
}

#[test]
fn charge_is_refunded_per_element_and_recharged_by_the_element() {
    let bytes = wire(4, 4);
    let mut d = decoder(&bytes, Some(8 + 4 * 32));
    let v = decode_vec_with(&mut d, word as ElementDecoder<_, _>).unwrap();
    assert_eq!(v.len(), 4);
    assert_eq!(d.bytes_read, 8 + 4 * 32);
}

#[test]
fn over_limit_charge_is_stored_before_it_is_rejected() {
    let bytes = wire(4, 4);
    let mut d = decoder(&bytes, Some(8 + 4 * 32 - 1));
    let err = decode_vec_with(&mut d, word as ElementDecoder<_, _>).unwrap_err();
    assert!(matches!(err, DecodeError::LimitExceeded));
    assert_eq!(d.bytes_read, 8 + 4 * 32, "the sum is written, then compared");
    assert_eq!(d.reader.slice.len(), 4 * 32, "no element was read");
}

#[test]
fn overflowing_products_and_sums_leave_the_counter_alone() {
    // 2^59 elements of 32 bytes overflow usize.
    let bytes = wire(1 << 59, 0);
    let mut d = decoder(&bytes, Some(usize::MAX));
    let err = decode_vec_with(&mut d, word as ElementDecoder<_, _>).unwrap_err();
    assert!(matches!(err, DecodeError::LimitExceeded));
    assert_eq!(d.bytes_read, 8);
    // The largest non-overflowing product still overflows the sum with the prefix charge.
    let bytes = wire((1 << 59) - 1, 0);
    let mut d = decoder(&bytes, Some(usize::MAX));
    d.bytes_read = 32;
    let err = decode_vec_with(&mut d, word as ElementDecoder<_, _>).unwrap_err();
    assert!(matches!(err, DecodeError::LimitExceeded));
    assert_eq!(d.bytes_read, 40);
}

#[test]
fn without_a_limit_a_huge_prefix_fails_on_the_first_missing_element() {
    let bytes = wire(1 << 59, 1);
    let mut d = decoder(&bytes, None);
    let err = decode_vec_with(&mut d, word as ElementDecoder<_, _>).unwrap_err();
    assert!(matches!(err, DecodeError::UnexpectedEnd { additional: 32 }));
    assert_eq!(d.bytes_read, 0);
}

#[test]
fn reservation_is_bounded_by_one_mebibyte() {
    assert_eq!(MAX_PREALLOCATION_BYTES / 32, 0x8000);
    assert_eq!(MAX_PREALLOCATION_BYTES / 24, 0xaaaa);
    assert_eq!(MAX_PREALLOCATION_BYTES / 72, 0x38e3);
    assert_eq!(MAX_PREALLOCATION_BYTES / 96, 0x2aaa);
    assert_eq!(MAX_PREALLOCATION_BYTES / 104, 0x2762);
    // One element more than the bound still decodes: the vector grows.
    let count = 0x8001usize;
    let bytes = wire(count as u64, count);
    let mut d = decoder(&bytes, None);
    let v = decode_vec_with(&mut d, word as ElementDecoder<_, _>).unwrap();
    assert_eq!(v.len(), count);
    assert_eq!(v[count - 1], [(count - 1) as u8; 32]);
}

#[test]
fn first_element_error_is_returned_unchanged() {
    let mut bytes = wire(3, 2);
    bytes.extend_from_slice(&[9u8; 7]); // truncated third element
    let mut d = decoder(&bytes, Some(1 << 20));
    let err = decode_vec_with(&mut d, word as ElementDecoder<_, _>).unwrap_err();
    assert!(matches!(err, DecodeError::UnexpectedEnd { additional: 25 }));
    assert_eq!(d.bytes_read, 8 + 3 * 32, "the failing element had already been recharged");
}

#[test]
fn prefix_errors_come_from_the_length_decoder() {
    let mut d = decoder(&[], None);
    assert!(matches!(
        decode_vec_with(&mut d, word as ElementDecoder<_, _>).unwrap_err(),
        DecodeError::UnexpectedEnd { .. }
    ));
    let mut d = decoder(&[254, 0, 0, 0, 0, 0, 0, 0, 0], None);
    assert!(matches!(
        decode_vec_with(&mut d, word as ElementDecoder<_, _>).unwrap_err(),
        DecodeError::InvalidIntegerType { found: IntegerType::U128, .. }
    ));
    let mut d = decoder(&[1], Some(7));
    assert!(matches!(
        decode_vec_with(&mut d, word as ElementDecoder<_, _>).unwrap_err(),
        DecodeError::LimitExceeded
    ));
}

#[test]
#[should_panic(expected = "subtract with overflow")]
fn refund_below_zero_panics() {
    let mut d = decoder(&[], Some(64));
    d.bytes_read = 31;
    d.unclaim_bytes_read(32);
}
