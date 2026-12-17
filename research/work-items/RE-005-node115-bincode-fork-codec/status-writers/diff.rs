use bincode_fork::{
    de::{GossipResponseWire as R, GossipStatusWire},
    enc::{GossipResponseRef::Status, encode_to_vec_sized},
    wire_compat::varint_buffer_writer::write_u64,
    *,
};
fn main() {
    let mut cases = 0;
    let mut states = 0;
    // One digit for each scalar, with an additional absent state for the fifth.
    let values = [
        0,
        1,
        250,
        251,
        65535,
        65536,
        u32::MAX as u64,
        1 << 32,
        u64::MAX,
    ];
    let n = values.len();
    for mut index in 0..n.pow(4) * (n + 1) {
        let fields = std::array::from_fn(|_| {
            let value = values[index % n];
            index /= n;
            value
        });
        let round = values.get(index).copied();
        let body = GossipStatusWire { fields, round };
        let response = Status(Some(&body));
        let mut expected = vec![2, 1];
        for x in fields {
            write_u64(&mut expected, x).unwrap();
        }
        expected.push(round.is_some() as u8);
        if let Some(x) = round {
            write_u64(&mut expected, x).unwrap();
        }
        let actual = encode_to_vec_sized(&response, standard()).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(encode_size(response, standard()), Ok(actual.len() as u64));
        for room in 0..=48 {
            let mut want = u64::MAX - room;
            let mut w = SizeWriter::with_initial(want);
            let ok = [2, 1]
                .into_iter()
                .chain(fields)
                .chain([round.is_some() as u64])
                .chain(round)
                .all(|x| sizes::count_u64(x, &mut want).is_ok());
            let result = response.encode(&mut EncoderImpl::new(&mut w, standard()));
            assert_eq!((result.is_ok(), w.bytes_written), (ok, want));
            states += 1;
        }
        let mut d = DecoderImpl::new(SliceReader::new(&actual), standard());
        assert_eq!(
            R::decode_with_calendar(&mut d, |_| panic!()),
            Ok(R::Status(Some(body)))
        );
        assert!(d.reader().remaining().is_empty());
        cases += 1;
    }
    println!("cases={cases} counter_states={states}");
}
