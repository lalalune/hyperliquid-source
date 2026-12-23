use node115_u32_varint::{ReadError, read_u32, read_u32_slow};

#[test]
fn direct_slow_loads_and_shortfalls() {
    for (marker, width, little, big) in [(251, 2, 0x3412, 0x1234), (252, 4, 0x78563412, 0x12345678)]
    {
        let bytes = [marker, 0x12, 0x34, 0x56, 0x78, 0xab];
        for flag in 0..=255 {
            for len in 1..=bytes.len() {
                let mut rest = &bytes[..len];
                let result = read_u32_slow(&mut rest, flag);
                if len <= width {
                    assert_eq!(
                        result,
                        Err(ReadError::UnexpectedEnd {
                            additional: (width + 1 - len) as u64
                        })
                    );
                    assert_eq!(rest, &bytes[1..len]);
                } else {
                    assert_eq!(result, Ok(if flag == 0 { little } else { big }));
                    assert_eq!(rest, &bytes[width + 1..len]);
                }
            }
        }
    }
}

#[test]
fn direct_slow_commits_invalid_marker_even_when_wrapper_would_keep_it() {
    for (marker, found_raw) in [(253, 3), (254, 4), (255, 12)] {
        let bytes = [marker, 1, 2, 3, 4];
        let mut rest = &bytes[..];
        let error = Err(ReadError::Invalid { found_raw });
        assert_eq!(read_u32(&mut rest, 0, 0, &mut 0), error);
        assert_eq!(rest, bytes);
        assert_eq!(read_u32_slow(&mut rest, 0), error);
        assert_eq!(rest, &bytes[1..]);
    }
}
