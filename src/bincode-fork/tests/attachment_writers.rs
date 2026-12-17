use bincode_fork::{enc::encode_to_vec_sized, wire_compat::attachment_reader::Attachment, *};
#[test]
fn id_has_no_length_and_payload_has_one() {
    let rows = vec![
        Attachment {
            id: [9; 32],
            bytes: [].into(),
        },
        Attachment {
            id: [3; 32],
            bytes: [251, 255].into(),
        },
    ];
    let mut wire = vec![2];
    wire.extend([9; 32]);
    wire.push(0);
    wire.extend([3; 32]);
    wire.extend([2, 251, 255]);
    assert_eq!(encode_to_vec_sized(&rows, standard()).unwrap(), wire);
    let mut d = DecoderImpl::new(SliceReader::new(&wire), standard().with_limit_bytes(89));
    assert_eq!(
        Vec::<Attachment>::decode(&mut d),
        Err(DecodeError::LimitExceeded)
    );
    assert_eq!(d.reader().remaining(), &[251, 255]);
}
#[test]
fn short_id_and_payload_leave_no_partial_copy() {
    let rows = vec![Attachment {
        id: [5; 32],
        bytes: [1, 2, 3].into(),
    }];
    for cap in 0..37 {
        let mut out = [99; 37];
        assert_eq!(
            encode_into_slice(&rows, &mut out[..cap], standard()),
            Err(EncodeError::UnexpectedEnd)
        );
        let used = match cap {
            0 => 0,
            1..=32 => 1,
            33 => 33,
            _ => 34,
        };
        assert!(out[used..].iter().all(|&x| x == 99));
    }
}
