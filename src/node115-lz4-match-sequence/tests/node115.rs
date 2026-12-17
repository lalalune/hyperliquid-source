use node115_lz4_match_sequence::{emit, Error};
// Inlined at 0x477ec19 and 0x477f328. Both excesses need a final zero.
#[test]
fn offset_never_half_commits_but_match_excess_can() {
    let literals = *b"abcdefghijklmno";
    let expected = b"\xff\0abcdefghijklmno\x34\x12\xff\0";
    for (capacity, committed, error) in [
        (1, 1, Some(Error::LiteralExtension)),
        (16, 2, Some(Error::Literals)),
        (18, 17, Some(Error::Offset)),
        (19, 19, Some(Error::MatchExtension)),
        (20, 20, Some(Error::MatchExtension)),
        (21, 21, None),
    ] {
        let mut sink = [0xa5; 22];
        let mut used = 0;
        assert_eq!(
            emit(&literals, 270, 0x1234, &mut sink[..capacity], &mut used).err(),
            error
        );
        assert_eq!(used, committed);
        assert_eq!(&sink[..used], &expected[..committed]);
        assert!(sink[used..].iter().all(|&v| v == 0xa5));
    }
}
