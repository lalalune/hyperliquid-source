use bincode_fork::{de::GossipRpcRequest as Request, *};

#[test]
fn consumed_length_is_independent_of_charge() {
    let input = [251, 0, 0, 252, 1, 0, 0, 0, 251, 2, 0, 99];
    let cfg = standard().with_limit_bytes(20);
    assert_eq!(
        decode_from_slice::<Request>(&input, cfg),
        Ok((
            Request::ClientBlocks {
                first: 1,
                second: 2
            },
            11
        ))
    );
    let mut d = DecoderImpl::new(SliceReader::new(&input), standard().with_limit_bytes(19));
    assert_eq!(Request::decode(&mut d), Err(DecodeError::LimitExceeded));
    assert_eq!(d.bytes_read(), 20);
    assert_eq!(d.reader().remaining(), &input[8..]);
}

#[test]
fn units_and_reserved_tags() {
    let cfg = standard().with_limit_bytes(4);
    assert_eq!(
        decode_from_slice::<Request>(&[1, 2], cfg),
        Ok((Request::Peers, 1))
    );
    assert_eq!(
        decode_from_slice::<Request>(&[252, 2, 0, 0, 0, 1], cfg),
        Ok((Request::Status, 5))
    );
    assert_eq!(
        decode_from_slice::<Request>(&[3], cfg),
        Err(DecodeError::UnexpectedVariant {
            type_name: "GossipRpcRequest",
            allowed: &AllowedEnumVariants::Range { min: 0, max: 2 },
            found: 3,
        })
    );
}
