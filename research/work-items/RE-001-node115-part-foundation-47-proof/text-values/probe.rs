use decimal::write_text_header;

fn main() {
    let mut descriptor = [0u8; 32];
    for (i, b) in descriptor.iter_mut().enumerate() {
        *b = i as u8 + 1;
    }
    let mut cases = 0;
    for (name, tag) in [
        (b":authority".as_slice(), 2),
        (b":scheme", 4),
        (b":path", 5),
        (b":protocol", 6),
    ] {
        let mut check = |bytes: &[u8]| {
            let ok = admission::validate(bytes).is_ok();
            let mut expected = [0xa5; 65];
            if ok {
                expected[..32].copy_from_slice(&descriptor);
                expected[64] = tag;
            } else {
                expected[0] = 7;
                expected[64] = 8;
            }
            let mut actual = [0xa5; 65];
            assert_eq!(
                write_text_header(name, bytes, &descriptor, &mut actual),
                Some(ok)
            );
            assert_eq!(actual, expected);
            cases += 1;
        };
        for n in 0..=u16::MAX {
            check(&n.to_le_bytes());
        }
        for bytes in [
            b"".as_slice(),
            b"\0",
            b"\xff",
            b"\xed\x9f\xbf",
            b"\xed\xa0\x80",
            b"\xf4\x8f\xbf\xbf",
            b"\xf4\x90\x80\x80",
            b"0123456789abcdef\xf0\x90\x80",
        ] {
            check(bytes);
        }
        for i in 0..name.len() {
            let mut bad = name.to_vec();
            bad[i] ^= 1;
            let mut out = [0xaa; 65];
            assert_eq!(write_text_header(&bad, b"", &descriptor, &mut out), None);
            assert_eq!(out, [0xaa; 65]);
        }
        let mut out = [0xaa; 65];
        assert_eq!(
            write_text_header(name, b"ok", &[0; 32], &mut out),
            Some(false)
        );
        assert_eq!((out[0], out[64]), (7, 8));
    }
    println!("{cases} value comparisons plus 31 name mutations and four zero sentinels passed");
}
