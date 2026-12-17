use bincode_fork::{
    AllowedEnumVariants, DecodeError as E, DecoderImpl, SliceReader, de::BlockWire, standard,
};

fn read(data: &[u8], limit: u64, used: usize, cost: u64) -> Result<BlockWire, E> {
    let mut d = DecoderImpl::new(SliceReader::new(data), standard().with_limit_bytes(limit));
    let mut calls = 0;
    let r = BlockWire::decode_with_calendar(&mut d, |_| {
        calls += 1;
        calls
    });
    assert_eq!(d.bytes_read(), cost);
    assert_eq!(d.reader().remaining(), &data[used..]);
    r
}

#[test]
fn option_claim_precedes_raw_tag() {
    let mut data = [0; 74];
    assert_eq!(read(&data, 189, 71, 190), Err(E::LimitExceeded));
    assert!(read(&data, 190, 72, 190).unwrap().commit_proof.is_none());
    for tag in 2..=255 {
        data[71] = tag;
        assert_eq!(
            read(&data, 190, 72, 190),
            Err(E::UnexpectedVariant {
                type_name: "core::option::Option<node::consensus::client_block::CommitProof>",
                allowed: &AllowedEnumVariants::Range { min: 0, max: 1 },
                found: tag.into()
            })
        );
    }
}

#[test]
fn proof_has_its_own_header_and_terminal_vote_count() {
    let mut data = [0; 182];
    data[71] = 1;
    data[80] = 255;
    data[81] = 19;
    data[143] = 42;
    data[181] = 250;
    assert_eq!(read(&data, 221, 72, 222), Err(E::LimitExceeded));
    assert_eq!(read(&data, 458, 180, 459), Err(E::LimitExceeded));
    let b = read(&data, 459, 181, 459).unwrap();
    let p = b.commit_proof.unwrap();
    assert_eq!((b.header.packed_date, p.header.packed_date), (1, 2));
    assert_eq!(p.signature.recovery, 255);
    assert_eq!(p.header.address[0], 19);
    assert_eq!(p.quorum.fields, [42, 0, 0, 0, 0]);
}
