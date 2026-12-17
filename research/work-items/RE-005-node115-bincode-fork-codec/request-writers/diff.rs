use bincode_fork::{
    de::GossipRpcRequest as Q, enc::encode_to_vec_sized,
    wire_compat::varint_buffer_writer::write_u64, *,
};
use sizes::{count_u32, count_u64};
fn main() {
    let mut cases = 0;
    let mut states = 0;
    let mut values = vec![
        0,
        1,
        250,
        251,
        252,
        65535,
        65536,
        u32::MAX as u64,
        1 << 32,
        u64::MAX,
    ];
    for bit in 1..64 {
        values.extend([(1u64 << bit) - 1, 1 << bit, (1 << bit) + 1]);
    }
    values.sort_unstable();
    values.dedup();
    for &first in &values {
        for &second in &values {
            let q = Q::ClientBlocks { first, second };
            let mut expected = vec![0];
            write_u64(&mut expected, first).unwrap();
            write_u64(&mut expected, second).unwrap();
            let actual = encode_to_vec_sized(&q, standard()).unwrap();
            assert_eq!(actual, expected);
            assert_eq!(
                decode_from_slice::<Q>(&actual, standard()),
                Ok((q, actual.len()))
            );
            assert_eq!(encode_size(q, standard()), Ok(actual.len() as u64));
            cases += 1;
            for room in 0..=19 {
                let mut want = u64::MAX - room;
                let mut w = SizeWriter::with_initial(want);
                let ok = count_u32(0, &mut want)
                    .and_then(|_| count_u64(first, &mut want))
                    .and_then(|_| count_u64(second, &mut want))
                    .is_ok();
                let result = q.encode(&mut EncoderImpl::new(&mut w, standard()));
                assert_eq!((result.is_ok(), w.bytes_written), (ok, want));
                states += 1;
            }
        }
    }
    println!(
        "{} unique values, {cases} pairs, {states} size states passed",
        values.len()
    );
}
