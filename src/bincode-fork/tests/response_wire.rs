use bincode_fork::{
    DecodeError as E, DecoderImpl, IntegerType, SliceReader,
    de::{ClientBlocksErrorWire as Server, GossipResponseWire as Response, GossipStatusWire},
    standard,
};

fn read(data: &[u8], limit: u64, used: usize, cost: u64) -> Result<Response, E> {
    let mut d = DecoderImpl::new(SliceReader::new(data), standard().with_limit_bytes(limit));
    let out = Response::decode_with_calendar(&mut d, |_| 1);
    assert_eq!(d.reader().remaining(), &data[used..]);
    assert_eq!(d.bytes_read(), cost);
    out
}

#[test]
fn address_refund_and_unmetered_word() {
    let data = [1, 1, 0, 1, 2, 3, 4, 1, 251, 9, 1, 99];
    assert_eq!(read(&data, 35, 2, 36), Err(E::LimitExceeded));
    assert_eq!(
        read(&data[..6], 36, 3, 16),
        Err(E::UnexpectedEnd { additional: 1 })
    );
    let Response::Addresses(rows) = read(&data, 36, 11, 25).unwrap() else {
        panic!()
    };
    assert_eq!(
        (rows[0].fixed, rows[0].flag, rows[0].value),
        (0x04030201, true, 265)
    );
    assert_eq!(
        read(&[1, 1, 0, 1, 2, 3, 4, 2], 36, 8, 17),
        Err(E::InvalidBooleanValue(2))
    );
    assert!(matches!(
        read(&[1, 1, 0, 1, 2, 3, 4, 0, 254], 36, 9, 25),
        Err(E::InvalidIntegerType {
            expected: IntegerType::Usize,
            ..
        })
    ));
}

#[test]
fn nested_markers_have_distinct_diagnostics() {
    for (data, name, cost) in [
        (&[3u8][..], "GossipRpcResponse", 4),
        (&[1, 1, 1], "NodeIp", 16),
        (
            &[2, 2],
            "core::option::Option<node::gossip_rpc::GossipStatus>",
            5,
        ),
        (
            &[2, 1, 1, 2, 3, 4, 2],
            "core::option::Option<l1::node_types::round::Round>",
            38,
        ),
    ] {
        assert!(
            matches!(read(data,100,data.len(),cost),Err(E::UnexpectedVariant{type_name,..}) if type_name==name)
        );
    }
    let data = [2, 1, 1, 2, 3, 4, 1, 5, 88];
    assert_eq!(read(&data, 12, 2, 13), Err(E::LimitExceeded));
    assert_eq!(read(&data, 45, 7, 46), Err(E::LimitExceeded));
    assert_eq!(
        read(&data, 46, 8, 46),
        Ok(Response::Status(Some(GossipStatusWire {
            fields: [1, 2, 3, 4],
            round: Some(5)
        })))
    );
}

#[test]
fn client_handoff() {
    assert_eq!(
        read(&[0, 1, 5, 6, 7, 99], 28, 5, 28),
        Ok(Response::ClientBlocks(Err(Server::Pair {
            index: 5,
            fields: [6, 7]
        })))
    );
    let mut data = vec![0, 0, 1];
    data.extend([0; 73]);
    assert_eq!(read(&data, 213, 75, 214), Err(E::LimitExceeded));
    assert!(matches!(read(&data,214,76,214),Ok(Response::ClientBlocks(Ok(v))) if v.len()==1));
}

#[test]
fn status_round_truncation_leaves_partial_payload_unread() {
    // #115 0x5aabe33 calls the fifth scalar reader after both Some tags.
    // The charge is 4 + 1 + 4*8 + 1 + 8, independent of the encoded width.
    for (marker, width, value) in [
        (251, 2, 0x0201),
        (252, 4, 0x0403_0201),
        (253, 8, 0x0807_0605_0403_0201),
    ] {
        let data = [2, 1, 1, 2, 3, 4, 1, marker, 1, 2, 3, 4, 5, 6, 7, 8, 99];
        assert_eq!(read(&data, 45, 7, 46), Err(E::LimitExceeded));
        assert_eq!(
            read(&data[..7], 46, 7, 46),
            Err(E::UnexpectedEnd { additional: 1 })
        );
        for present in 0..width {
            assert_eq!(
                read(&data[..8 + present], 46, 8, 46),
                Err(E::UnexpectedEnd {
                    additional: width - present
                })
            );
        }
        for input in [&data[..8 + width], &data[..]] {
            assert_eq!(
                read(input, 46, 8 + width, 46),
                Ok(Response::Status(Some(GossipStatusWire {
                    fields: [1, 2, 3, 4],
                    round: Some(value),
                })))
            );
        }
    }
}

#[test]
fn status_round_invalid_marker_switches_at_nine_remaining_bytes() {
    for (marker, found) in [(254, IntegerType::U128), (255, IntegerType::Reserved)] {
        let data = [2, 1, 1, 2, 3, 4, 1, marker, 1, 2, 3, 4, 5, 6, 7, 8];
        // 0x5821281 selects the slow reader through eight remaining bytes.
        // It consumes the marker. The fast error preserves it and reports U32.
        for (input, used, expected) in [
            (&data[..15], 8, IntegerType::U64),
            (&data[..16], 7, IntegerType::U32),
        ] {
            assert_eq!(
                read(input, 46, used, 46),
                Err(E::InvalidIntegerType { expected, found })
            );
        }
    }
}
