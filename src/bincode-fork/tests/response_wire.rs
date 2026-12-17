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
