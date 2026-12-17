use node115_fixed20_record_encoder::{count, write, Record, SizeBoundary};
// RE-005-fixed20-record-encoder-115, paired 0x5967d90 and 0x5967e80.
#[test]
fn prefix_then_fields_with_partial_marker_on_count_overflow() {
    let record = Record {
        prefix: *b"0123456789abcdefghij",
        words: [250, 251, 65536, 1 << 32],
    };
    let mut bytes = vec![7];
    write(&record, &mut bytes).unwrap();
    assert_eq!(&bytes[..21], b"\x070123456789abcdefghij");
    assert_eq!(
        &bytes[21..],
        &[250, 251, 251, 0, 252, 0, 0, 1, 0, 253, 0, 0, 0, 0, 1, 0, 0, 0]
    );
    let mut exact = 1;
    assert_eq!(count(&record, &mut exact), Ok(()));
    assert_eq!(exact, 39);
    let mut counter = u64::MAX - 22;
    assert_eq!(count(&record, &mut counter), Err(SizeBoundary::Field(1)));
    assert_eq!(counter, u64::MAX);
    let mut counter = u64::MAX - 19;
    assert_eq!(count(&record, &mut counter), Err(SizeBoundary::Prefix));
    assert_eq!(counter, u64::MAX - 19);
}
