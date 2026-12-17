#[path = "../list.rs"]
mod framing;
use framing::{read_flag_pair_list, ListError};
use node115_rlp_flag_pair::DecodeError;

// One word stands in for the unknown earlier fields at the indirect call.
#[test]
fn declared_length_is_checked_last() {
    for len in 0..=55 {
        let mut data = [0xaa; 57];
        data[..6].copy_from_slice(&[7, 0xc0 + len, 8, 1, 9, 10]);
        let mut reader = &data[1..];
        let result = read_flag_pair_list(&mut reader, |r| r.read_word256());
        if len == 4 {
            let (prefix, pair) = result.unwrap();
            assert_eq!(prefix, [8, 0, 0, 0]);
            assert!(pair.flag);
            assert_eq!(pair.first, [9, 0, 0, 0]);
            assert_eq!(pair.second, [10, 0, 0, 0]);
        } else {
            assert_eq!(
                result,
                Err(ListError::Length {
                    expected: len.into(),
                    actual: 4
                })
            );
        }
        assert_eq!(reader, &data[6..]);
    }
}

#[test]
fn corrupt_fields_preempt_length_errors() {
    for (data, code, used) in [
        ([0xc0, 0, 1, 9, 10], 1, 2),
        ([0xc1, 8, 2, 9, 10], 9, 3),
        ([0xc2, 8, 1, 0, 10], 1, 4),
        ([0xc3, 8, 1, 9, 0], 1, 5),
    ] {
        let mut r = &data[..];
        assert_eq!(
            read_flag_pair_list(&mut r, |r| r.read_word256()),
            Err(ListError::Decode(DecodeError { code }))
        );
        assert_eq!(data.len() - r.len(), used);
    }
}

#[test]
fn header_rejections_and_cursor() {
    for (bytes, code, used) in [
        (&[][..], 2, 0),
        (&[0x7f], 6, 0),
        (&[0x80], 6, 1),
        (&[0x81], 2, 1),
        (&[0x81, 0x7f], 3, 1),
        (&[0x81, 0x80], 6, 1),
        (&[0x82, 1], 2, 1),
        (&[0x82, 1, 2], 6, 1),
        (&[0xc2, 1], 2, 1),
        (&[0xf9, 1], 2, 1),
        (&[0xf9, 0, 56], 1, 3),
        (&[0xf8, 55], 4, 2),
        (&[0xf8, 56], 2, 2),
        (&[0xff; 9], 2, 9),
    ] {
        let mut reader = bytes;
        assert_eq!(
            read_flag_pair_list::<()>(&mut reader, |_| panic!("unexpected fields")),
            Err(ListError::Decode(DecodeError { code }))
        );
        assert_eq!(bytes.len() - reader.len(), used);
    }
}

#[test]
fn long_list_and_string_same_length() {
    let mut bytes = [1; 59];
    bytes[..5].copy_from_slice(&[0xf8, 56, 1, 1, 0xa0]);
    bytes[37] = 0x94;
    let mut r = &bytes[..];
    read_flag_pair_list(&mut r, |r| r.read_word256()).unwrap();
    assert_eq!(r, &[1]);
    bytes[0] = 0xb8;
    let mut r = &bytes[..];
    assert_eq!(
        read_flag_pair_list::<()>(&mut r, |_| panic!()),
        Err(ListError::Decode(DecodeError { code: 6 }))
    );
    assert_eq!(bytes.len() - r.len(), 2);
}
