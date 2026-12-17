use bincode_fork::{octet_flag_frame, Decode, DecoderImpl, SliceReader, standard};
fn main() {
    let mut cases = 0;
    for octet in 0..=u8::MAX {
        for flag in [false, true] {
            let encoded = octet_flag_frame::encode(octet, flag).unwrap();
            assert_eq!(encoded.as_slice(), &[octet, u8::from(flag), 0]);
            assert_eq!(encoded.len(), 3);
            assert_eq!(encoded.capacity(), 3);
            let mut decoder = DecoderImpl::new(SliceReader::new(&encoded), standard());
            assert_eq!(u8::decode(&mut decoder).unwrap(), octet);
            assert_eq!(u32::decode(&mut decoder).unwrap(), u32::from(flag));
            assert_eq!(u8::decode(&mut decoder).unwrap(), 0);
            cases += 1;
        }
    }
    println!("PASS {cases} exhaustive octet/valid-flag cases, capacity=3, sequential codec readback");
}
