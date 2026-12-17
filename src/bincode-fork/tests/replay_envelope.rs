use bincode_fork::{de::ReplayWire, enc::encode_to_vec_sized, *};

fn read(input: &[u8], limit: u64) -> (Result<ReplayWire, DecodeError>, usize, u64) {
    let mut d = DecoderImpl::new(SliceReader::new(input), standard().with_limit_bytes(limit));
    let value = ReplayWire::decode_with_calendar(&mut d, |day| {
        assert_eq!(day, 719163);
        (1970 << 13) | 26
    });
    (
        value,
        input.len() - d.reader().remaining().len(),
        d.bytes_read(),
    )
}

#[test]
fn replay_block_attachment_presence() {
    for tail in [vec![0], vec![1, 0], {
        let mut bytes = vec![1, 1];
        bytes.extend(0..32);
        bytes.extend([3, 253, 254, 255]);
        bytes
    }] {
        let mut wire = vec![0; 73]; // variant, signature, epoch header with quorum, no proof
        wire.extend(&tail);
        let mut input = wire.clone();
        input.push(0xee);
        let (value, used, _) = read(&input, 1000);
        let value = value.unwrap();
        let ReplayWire::Block { attachments, .. } = &value else {
            panic!()
        };
        assert_eq!(
            attachments.as_ref().map(Vec::len),
            tail.get(1).map(|n| *n as usize)
        );
        assert_eq!(used, wire.len());
        assert_eq!(encode_to_vec_sized(&value, standard()).unwrap(), wire);
        for cut in 0..wire.len() {
            assert!(read(&wire[..cut], 1000).0.is_err());
            assert_eq!(
                encode_into_slice(&value, &mut vec![0; cut], standard()),
                Err(EncodeError::UnexpectedEnd)
            );
        }
    }
    let mut bad = [0; 75];
    bad[73] = 2;
    assert!(
        matches!(read(&bad,1000),(Err(DecodeError::UnexpectedVariant{found:2,type_name,..}),74,_) if type_name.contains("ConsensusTxHash"))
    );
}

#[test]
fn replay_tx_length_and_budget() {
    let (value, used, charge) = read(&[251, 1, 0, 251, 2, 0, 255, 0, 99], 14);
    let value = value.unwrap();
    assert_eq!((used, charge), (8, 14));
    assert_eq!(value, ReplayWire::Tx(vec![255, 0]));
    assert_eq!(
        encode_to_vec_sized(&value, standard()).unwrap(),
        [1, 2, 255, 0]
    );
    assert_eq!(
        read(&[1, 2, 42], 14),
        (Err(DecodeError::InvalidBytesLength), 2, 14)
    );
    assert_eq!(
        read(&[1, 2, 42], 13),
        (Err(DecodeError::LimitExceeded), 2, 14)
    );
    assert!(matches!(
        read(&[251, 0, 1, 99], 4),
        (
            Err(DecodeError::UnexpectedVariant {
                type_name: "ClientBlockWireOrTx",
                found: 256,
                ..
            }),
            3,
            4
        )
    ));
}
