use bincode_fork::{
    de::GossipResponse,
    enc::{GossipResponseRef::Addresses, encode_to_vec_sized},
    peers::{Peer, PeerSet},
    wire_compat::varint_buffer_writer::write_u64,
    *,
};
fn main() {
    let mut cases = 0;
    let mut states = 0;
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
    for n in [0u32, 1, 2, 63, 64, 65, 250, 251, 256, 65535, 65536] {
        for phase in 0..if n > 256 { 1 } else { 18 } {
            let row = |i: u32| Peer {
                key: i.to_be_bytes(),
                value: values[(i as usize + phase) % 9],
                flag: (i as usize + phase) % 2 == 0,
            };
            let peers = PeerSet::from_wire((0..n).rev().map(row).collect());
            let response = Addresses(&peers);
            let mut expected = vec![1];
            write_u64(&mut expected, n as u64).unwrap();
            for i in 0..n {
                let r = row(i);
                expected.push(0);
                expected.extend(r.key);
                expected.push(r.flag as u8);
                write_u64(&mut expected, r.value).unwrap();
            }
            let actual = encode_to_vec_sized(&response, standard()).unwrap();
            assert_eq!(actual, expected);
            assert_eq!(encode_size(response, standard()), Ok(actual.len() as u64));
            let mut d = DecoderImpl::new(
                SliceReader::new(&expected),
                standard().with_limit_bytes(12 + 24 * n as u64),
            );
            assert_eq!(
                GossipResponse::decode_with_calendar(&mut d, |_| panic!()).unwrap(),
                GossipResponse::Addresses(PeerSet::from_wire((0..n).map(row).collect()))
            );
            assert!(d.reader().remaining().is_empty());
            if n <= 256 {
                for room in 0..=actual.len() as u64 {
                    let mut want = u64::MAX - room;
                    let mut w = SizeWriter::with_initial(want);
                    let mut scalar = |x| sizes::count_u64(x, &mut want).is_ok();
                    let ok = scalar(1)
                        && scalar(n as u64)
                        && (0..n).all(|i| {
                            if sizes::count_u64(0, &mut want).is_err() {
                                return false;
                            }
                            let Some(next) = want.checked_add(4) else {
                                return false;
                            };
                            want = next;
                            sizes::count_u64(1, &mut want).is_ok()
                                && sizes::count_u64(row(i).value, &mut want).is_ok()
                        });
                    let got = response.encode(&mut EncoderImpl::new(&mut w, standard()));
                    assert_eq!((got.is_ok(), w.bytes_written), (ok, want));
                    states += 1;
                }
            }
            cases += 1;
        }
    }
    println!("cases={cases} counter_states={states}");
}
