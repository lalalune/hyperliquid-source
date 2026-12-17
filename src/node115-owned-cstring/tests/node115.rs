use node115_owned_cstring::{convert, Error};
// 0x141e960 copies before the first-NUL scan. The error owns all bytes.
#[test]
fn first_zero_survives_scan_boundaries_with_unmodified_tail() {
    for position in [0, 15, 16, 31, 32] {
        let mut bytes = vec![0xff; position];
        bytes.extend([0, 5, 0]);
        let result = convert(&bytes);
        assert_eq!(result, Err(Error::InteriorNul { position, bytes }));
    }
    assert_eq!(convert(&[]), Ok(vec![0]));
    assert_eq!(
        convert(&[0x80; 32]).unwrap(),
        [&[0x80; 32][..], &[0]].concat()
    );
}
