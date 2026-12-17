use node115_gossip_response_record_reader::{Error, Reader};
// RE-005-node115-u64-reader-state, 0x5821250 and slow helper 0x58225c0.
#[test]
fn invalid_marker_has_path_specific_constructor_and_cursor() {
    let bytes = [254; 9];
    for (len, expected_raw, advance) in [(8, 3, 1), (9, 2, 0)] {
        let mut reader = Reader::new(&bytes[..len], Some(8), 0);
        assert_eq!(
            reader.read_u64(),
            Err(Error::Invalid {
                expected_raw,
                found_raw: 4
            })
        );
        assert_eq!(reader.charged(), 8);
        assert_eq!(reader.remaining().as_ptr(), bytes[advance..].as_ptr());
        assert_eq!(reader.read_u64(), Err(Error::Limit));
        assert_eq!(
            (reader.remaining(), reader.charged()),
            (&bytes[advance..len], 16)
        );
    }
}
