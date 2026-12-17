use bincode_fork::{DecodeError as E, DecoderImpl, SliceReader, de::ClientWire, standard};

fn read(data: &[u8], limit: u64, used: usize, cost: u64) -> Result<Vec<ClientWire>, E> {
    let mut d = DecoderImpl::new(SliceReader::new(data), standard().with_limit_bytes(limit));
    let r = ClientWire::decode_payload_with_calendar(&mut d, |_| 1);
    assert_eq!(d.bytes_read(), cost);
    assert_eq!(d.reader().remaining(), &data[used..]);
    r
}

#[test]
fn reservation_overflow_and_refund() {
    let mut wide = vec![253];
    wide.extend((1u64 << 60).to_le_bytes());
    assert_eq!(read(&wide, u64::MAX, 9, 8), Err(E::LimitExceeded));
    assert_eq!(read(&[2], 39, 1, 40), Err(E::LimitExceeded));
    assert_eq!(read(&[2], 55, 1, 56), Err(E::LimitExceeded));
    assert_eq!(
        read(&[2], 56, 1, 56),
        Err(E::UnexpectedEnd { additional: 1 })
    );
    assert!(read(&[0, 255], 8, 1, 8).unwrap().is_empty());
}

#[test]
fn pending_client_survives_nested_blob_charge() {
    let mut data = vec![2];
    data.extend([0; 72]);
    data.push(1);
    data.extend([7; 32]);
    data.extend([3, 254, 255]);
    // 8 count + 16 pending + 190 block + 8 count + 32 hash + 8 length + 3 raw
    assert_eq!(read(&data, 264, 107, 265), Err(E::LimitExceeded));
    assert_eq!(read(&data, 265, 107, 265), Err(E::InvalidBytesLength));
    data.push(251);
    data.extend([0; 73]);
    data.push(99);
    assert_eq!(read(&data, 446, 182, 447), Err(E::LimitExceeded));
    let clients = read(&data, 447, 183, 447).unwrap();
    assert_eq!(clients.len(), 2);
    assert_eq!(&*clients[0].attachments[0].bytes, &[254, 255, 251]);
    assert!(clients[1].attachments.is_empty());
}
