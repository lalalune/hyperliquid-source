// MIT. Exercise the same generic specialization as the object comparison.
#[test]
fn wire_cases() {
    use DecodeError::*;
    fn run(
        input: &[u8],
        limit: Option<usize>,
        used: usize,
        consumed: usize,
        charged: usize,
    ) -> Result<Vec<u8>, DecodeError> {
        let mut d = DecoderImpl {
            reader: SliceReader { slice: input },
            config: Configuration { limit },
            bytes_read: used,
        };
        let result = Vec::<u8>::decode(&mut d);
        assert_eq!(d.reader.slice, &input[consumed..]);
        assert_eq!(d.bytes_read, charged);
        result
    }
    assert_eq!(run(&[0, 9], Some(8), 0, 1, 8).unwrap(), []);
    assert_eq!(run(&[2, 5, 6, 7], Some(10), 0, 3, 10).unwrap(), [5, 6]);
    assert_eq!(run(&[251, 1, 0, 3], None, 4, 4, 4).unwrap(), [3]);
    assert!(matches!(
        run(&[2, 5], Some(10), 0, 1, 10),
        Err(InvalidBytesLength)
    ));
    assert!(matches!(
        run(&[2, 5], Some(9), 0, 1, 10),
        Err(LimitExceeded)
    ));
    assert!(matches!(run(&[2], Some(7), 0, 0, 8), Err(LimitExceeded)));
    assert!(matches!(
        run(&[252, 3], None, 0, 1, 0),
        Err(UnexpectedEnd { additional: 3 })
    ));
    let huge = [253, 255, 255, 255, 255, 255, 255, 255, 255];
    assert!(matches!(
        run(&huge, Some(usize::MAX), 0, 9, 8),
        Err(LimitExceeded)
    ));
    assert!(matches!(run(&huge, None, 0, 9, 0), Err(InvalidBytesLength)));
    for n in [8, 9] {
        assert!(matches!(
            run(&[254; 9][..n], None, 0, usize::from(n == 8), 0),
            Err(InvalidIntegerType { .. })
        ));
    }
}
