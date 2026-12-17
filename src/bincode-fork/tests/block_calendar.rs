use bincode_fork::{
    de::{GossipResponse, ReplayWire},
    *,
};

#[test]
fn generic_decoders_preserve_epoch_and_pre_epoch() {
    for (sec, packed, sod) in [
        (0, (1970 << 13) | 26, 0),
        (1, (1969 << 13) | (365 << 4) | 9, 86399),
    ] {
        let mut replay = [0; 75];
        replay[31] = sec;
        replay[74] = 0xee;
        let (r, n) = decode_from_slice::<ReplayWire>(&replay, standard()).unwrap();
        assert_eq!(n, 74);
        let ReplayWire::Block { block, .. } = &r else {
            panic!()
        };
        assert_eq!(
            (block.header.packed_date, block.header.second_of_day),
            (packed, sod)
        );
        assert_eq!(encode_to_vec(&r, standard()).unwrap(), replay[..n]);
        let mut gossip = vec![0, 0, 1];
        gossip.extend(&replay[1..]);
        let (g, n) = decode_from_slice::<GossipResponse>(&gossip, standard()).unwrap();
        assert_eq!(n, 76);
        assert_eq!(encode_to_vec(&g, standard()).unwrap(), gossip[..n]);
        let GossipResponse::ClientBlocks(Ok(rows)) = g else {
            panic!()
        };
        assert_eq!(rows[0].block.header, block.header);
    }
}

#[test]
fn nested_date_rejection_stops_before_parent() {
    let mut wire = vec![0; 73];
    wire[72] = 1;
    wire.extend([0; 30]);
    wire.push(253);
    // +10^13 seconds fits i32 CE days but exceeds the packed year range.
    wire.extend(20_000_000_000_000u64.to_le_bytes());
    wire.extend([0, 255]);
    let mut d = DecoderImpl::new(SliceReader::new(&wire), standard().with_limit_bytes(1000));
    assert_eq!(
        ReplayWire::decode(&mut d),
        Err(DecodeError::OtherString(
            "invalid time secs=10000000000000 nsecs=0".into()
        ))
    );
    assert_eq!(d.reader().remaining(), &[255]);
}
