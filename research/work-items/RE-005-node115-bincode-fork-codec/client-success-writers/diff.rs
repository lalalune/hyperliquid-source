use bincode_fork::{
    de::GossipResponse, enc::encode_to_vec_sized, wire_compat::varint_buffer_writer::write_u64, *,
};
use client::{admit_timestamp, decode_payload_prefix};
fn main() {
    let mut checked = 0;
    for day in (-146097..146097).chain([719162, 719163, 730179, -95746000, 95744000]) {
        let offset = match day % 4 {
            0 => 0,
            1 => 59,
            2 => 86398,
            _ => 86399,
        };
        let seconds = (day as i64 - 719163) * 86400 + offset;
        let nanos = if offset % 60 == 59 {
            1999999999
        } else {
            999999999
        };
        let stamp = admit_timestamp(seconds, nanos).unwrap();
        let mut wire = vec![0, 0, 1];
        wire.extend([0; 9 + 20 + 1]);
        let zigzag = if seconds < 0 {
            (-seconds * 2 - 1) as u64
        } else {
            seconds as u64 * 2
        };
        write_u64(&mut wire, zigzag).unwrap();
        wire.push(252);
        wire.extend(nanos.to_le_bytes());
        wire.extend([0; 39 + 1 + 1]);
        let mut d = DecoderImpl::new(SliceReader::new(&wire), standard());
        let r = GossipResponse::decode_with_calendar(&mut d, |ce| {
            assert_eq!(ce, day);
            stamp.packed_date
        })
        .unwrap();
        let out = encode_to_vec_sized(&r, standard()).unwrap();
        assert_eq!(out, wire);
        assert_eq!(encode_size(&r, standard()).unwrap(), wire.len() as u64);
        let other = decode_payload_prefix(&out[2..]);
        assert!(other.remaining.is_empty());
        assert_eq!(other.result.unwrap()[0].block.header.timestamp, stamp);
        checked += 1;
    }
    println!("calendar/wire/size/independent reader cases {checked}");
    for count in [0usize, 1, 2, 250, 251, 65535, 65536] {
        let mut wire = vec![0, 0];
        write_u64(&mut wire, count as u64).unwrap();
        wire.resize(wire.len() + 73 * count, 0);
        let mut d = DecoderImpl::new(SliceReader::new(&wire), standard());
        let r = GossipResponse::decode_with_calendar(&mut d, |_| {
            admit_timestamp(0, 0).unwrap().packed_date
        })
        .unwrap();
        let out = encode_to_vec_sized(&r, standard()).unwrap();
        assert_eq!(out, wire);
        assert_eq!(
            decode_payload_prefix(&out[2..]).result.unwrap().len(),
            count
        );
        println!("clients {count} bytes {}", wire.len());
    }
}
