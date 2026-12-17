use node115_lz4_literal_encoder::{encode, Error};
// 0x477f750, final literal sequence with exact 255-byte excess.
#[test]
fn extension_commits_individually_and_copy_is_all_or_nothing() {
    let mut input = [0x33; 272];
    input[1] = 0x42;
    input[270] = 0x77;
    for (capacity, end, error) in [
        (1, 1, Some(Error::Token)),
        (2, 2, Some(Error::Extension)),
        (3, 3, Some(Error::Extension)),
        (273, 4, Some(Error::Literals)),
        (274, 274, None),
    ] {
        let mut sink = [0xa5; 275];
        let mut used = 1;
        assert_eq!(
            encode(&input, 1, 271, &mut sink[..capacity], &mut used).err(),
            error
        );
        assert_eq!(used, end);
        let prefix = [0xa5, 0xf0, 255, 0];
        assert_eq!(&sink[..end.min(4)], &prefix[..end.min(4)]);
        if error.is_none() {
            assert_eq!(&sink[4..274], &input[1..271]);
        }
        assert!(sink[end..].iter().all(|&b| b == 0xa5));
    }
}
