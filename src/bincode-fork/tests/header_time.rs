use bincode_fork::{
    DecodeError as E, DecoderImpl, SliceReader, de::BlockHeaderWire as Header, standard,
};

fn read(
    data: &[u8],
    limit: u64,
    used: usize,
    charge: u64,
    date: impl FnOnce(i32) -> u32,
) -> Result<Header, E> {
    let mut d = DecoderImpl::new(SliceReader::new(data), standard().with_limit_bytes(limit));
    let r = Header::decode_with_calendar(&mut d, date);
    assert_eq!(d.reader().remaining(), &data[used..]);
    assert_eq!(d.bytes_read(), charge);
    r
}

#[test]
fn negative_seconds_roll_back_before_calendar() {
    let mut data = vec![0; 21];
    data.extend([1, 252]);
    data.extend(1_999_999_999u32.to_le_bytes());
    data.extend([0; 39]);
    data.push(255);
    let h = read(&data, 124, 66, 124, |day| {
        assert_eq!(day, 719162);
        42
    })
    .unwrap();
    assert_eq!(
        (h.packed_date, h.second_of_day, h.nanoseconds),
        (42, 86399, 1_999_999_999)
    );
}

#[test]
fn timestamp_failure_leaves_parent_unread() {
    let mut data = vec![0; 21];
    data.extend([3, 252]);
    data.extend(1_000_000_000u32.to_le_bytes());
    data.push(255);
    assert_eq!(read(&data, 35, 21, 36, |_| panic!()), Err(E::LimitExceeded));
    assert_eq!(read(&data, 39, 22, 40, |_| panic!()), Err(E::LimitExceeded));
    assert_eq!(
        read(&data, 40, 27, 40, |_| 1),
        Err(E::OtherString(
            "invalid time secs=-2 nsecs=1000000000".into()
        ))
    );
    assert_eq!(
        read(&[0; 24], 40, 23, 40, |_| 0),
        Err(E::OtherString("invalid time secs=0 nsecs=0".into()))
    );
    data.truncate(21);
    data.extend([253, 255, 255, 255, 255, 255, 255, 255, 255, 0, 255]);
    assert_eq!(
        read(&data, 40, 31, 40, |_| panic!()),
        Err(E::OtherString(
            "invalid time secs=-9223372036854775808 nsecs=0".into()
        ))
    );
}

#[test]
fn hash_reservation_and_second_row_shortfall() {
    let mut data = [0; 84];
    data[20] = 2;
    assert_eq!(read(&data, 91, 21, 92, |_| panic!()), Err(E::LimitExceeded));
    assert_eq!(
        read(&data, 92, 53, 92, |_| panic!()),
        Err(E::UnexpectedEnd { additional: 1 })
    );
    let mut overflow = vec![0; 20];
    overflow.push(253);
    overflow.extend((1u64 << 59).to_le_bytes());
    assert_eq!(
        read(&overflow, u64::MAX, 29, 28, |_| panic!()),
        Err(E::LimitExceeded)
    );
}
