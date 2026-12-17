use bincode_fork::{
    de::GossipResponse,
    enc::{GossipResponseRef, encode_to_vec_sized},
    *,
};

fn calendar(day: i32) -> u32 {
    match day {
        719162 => (1969 << 13) | (365 << 4) | 9,
        719163 => (1970 << 13) | (1 << 4) | 10,
        _ => panic!("unexpected day {day}"),
    }
}

fn fixture() -> Vec<u8> {
    let mut v = vec![0, 0, 2];
    v.extend([1, 2, 3, 4, 5, 6, 7, 8, 255]);
    v.extend([9; 20]);
    v.push(1);
    v.extend([10; 32]);
    v.extend([1, 252, 0, 202, 154, 59]); // -1 s, 1_000_000_000 ns
    v.extend([0; 39]); // quorum parent
    v.push(1);
    v.extend([0; 9 + 20 + 1 + 2]); // proof at epoch
    v.extend([1, 42]); // timeout
    v.extend([0; 38]);
    v.extend([0, 0]); // no timeout votes or extra quorum
    v.push(99);
    v.extend([0; 37]); // terminal quorum
    v.push(1);
    v.extend([11; 32]);
    v.extend([3, 253, 254, 255]);
    v.extend([0; 73]); // second block, no proof, empty attachments
    v
}

#[test]
fn two_clients_with_nested_proof_and_leap_second() {
    let wire = fixture();
    let mut d = DecoderImpl::new(SliceReader::new(&wire), standard());
    let response = GossipResponse::decode_with_calendar(&mut d, calendar).unwrap();
    assert!(d.reader().remaining().is_empty());
    let GossipResponse::ClientBlocks(Ok(rows)) = &response else {
        panic!()
    };
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].block.header.second_of_day, 86399);
    assert_eq!(
        rows[0].block.commit_proof.as_ref().unwrap().quorum.fields[0],
        99
    );
    assert_eq!(encode_to_vec_sized(&response, standard()).unwrap(), wire);
    assert_eq!(
        encode_size(GossipResponseRef::ClientBlocks(rows), standard()),
        Ok(wire.len() as u64)
    );
    for cap in 0..wire.len() {
        let mut out = vec![0xcc; cap];
        assert_eq!(
            encode_into_slice(&response, &mut out, standard()),
            Err(EncodeError::UnexpectedEnd)
        );
        let mut d = DecoderImpl::new(SliceReader::new(&wire[..cap]), standard());
        assert!(GossipResponse::decode_with_calendar(&mut d, calendar).is_err());
    }
}

#[test]
fn success_prefix_and_proof_errors() {
    assert_eq!(
        encode_to_vec_sized(&GossipResponseRef::ClientBlocks(&[]), standard()).unwrap(),
        [0, 0, 0]
    );
    let mut wire = [0; 76];
    wire[2] = 1;
    for (limit, ok) in [(213, false), (214, true)] {
        let mut d = DecoderImpl::new(SliceReader::new(&wire), standard().with_limit_bytes(limit));
        let r = GossipResponse::decode_with_calendar(&mut d, calendar);
        if ok {
            assert_eq!(encode_to_vec_sized(&r.unwrap(), standard()).unwrap(), wire);
        } else {
            assert_eq!(r, Err(DecodeError::LimitExceeded));
        }
    }
    wire[74] = 2;
    let mut d = DecoderImpl::new(SliceReader::new(&wire), standard());
    assert!(matches!(
        GossipResponse::decode_with_calendar(&mut d, calendar),
        Err(DecodeError::UnexpectedVariant { found: 2, .. })
    ));
    assert_eq!(d.reader().remaining(), &[0]);
}
