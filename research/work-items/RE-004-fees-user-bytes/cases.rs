// SPDX-License-Identifier: MIT
#[test]
fn bin_is_a_sequence_of_bytes_not_pairs() {
    for tag in [0xc4, 0xc5, 0xc6] {
        let width = 1usize << (tag - 0xc4);
        let header = |n: u32| {
            let mut b = vec![tag];
            b.extend_from_slice(&n.to_be_bytes()[4 - width..]);
            b
        };
        assert!(states(&header(0)).unwrap().0.is_empty());
        assert!(states(&header(1)).is_err());
        for byte in 0u8..=255 {
            let mut data = header(1);
            data.push(byte);
            let err = states(&data).err().unwrap();
            assert_eq!(
                err.to_string(),
                format!("invalid type: integer `{byte}`, expected a tuple of size 2")
            );
        }
        for n in [2, 4227, 4228, 4229] {
            if width == 1 && n > 255 {
                continue;
            }
            let mut data = header(n);
            data.resize(1 + width + n as usize, 0x90);
            let err = states(&data).err().unwrap();
            assert_eq!(
                err.to_string(),
                "invalid type: integer `144`, expected a tuple of size 2"
            );
        }
    }
    let pair = wire(b"1");
    assert_eq!(states(&pair).unwrap().0.len(), 1);
    let mut wrapped = vec![0xc4, pair.len() as u8];
    wrapped.extend(pair);
    assert_eq!(
        states(&wrapped).err().unwrap().to_string(),
        "invalid type: integer `145`, expected a tuple of size 2"
    );
}
