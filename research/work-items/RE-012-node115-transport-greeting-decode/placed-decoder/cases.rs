#[test]
fn field_exits() {
    // Wire prefix, budget, returned tag, bytes claimed, bytes consumed.
    for (input, limit, tag, charged, consumed) in [
        (&[][..], 9, 0, 1, 0),
        (&[2, 1, 0], 9, 8, 1, 1),
        (&[1, 2, 0], 9, 5, 5, 2),
        (&[1, 1, 1], 9, 5, 9, 3),
        (&[1, 1, 0], 4, 2, 5, 1),
        (&[1, 1, 0], 8, 2, 9, 2),
        (&[1, 1, 0, 99], 9, 18, 9, 3),
    ] {
        let mut decoder = DecoderImpl {
            config: scalar::Configuration { limit: Some(limit) },
            reader: SliceReader { slice: input },
            bytes_read: 0,
        };
        let actual = match TcpGreeting::decode(&mut decoder) {
            Ok(value) => {
                assert!(value.send_abci);
                assert_eq!(value.broadcast_group, BroadcastGroup::SplitClientBlocks);
                assert_eq!(value.id, TcpId::Live);
                18
            }
            Err(error) => error.tag(),
        };
        assert_eq!(
            (actual, decoder.bytes_read, decoder.reader.slice),
            (tag, charged, &input[consumed..])
        );
    }
}
