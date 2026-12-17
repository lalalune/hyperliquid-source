use node115_replay_forward_frame::{Error, append_opaque, decode_prefix};

#[test]
fn opaque_width_and_growth_boundaries() {
    let origin = *b"0123456789abcdefghij";
    for (len, length) in [
        (0, &[0][..]),
        (250, &[250]),
        (251, &[251, 251, 0]),
        (65535, &[251, 255, 255]),
        (65536, &[252, 0, 0, 1, 0]),
        (0x10203, &[252, 3, 2, 1, 0]),
    ] {
        let payload: Vec<_> = (0..len).map(|i| i as u8).collect();
        let size = 21 + length.len() + len;
        for spare in [0, 19, 20, 21, 22, size - 1, size] {
            let mut out = Vec::with_capacity(2 + spare);
            out.extend([0xab, 0xcd]);
            append_opaque(&mut out, &origin, &payload).unwrap();
            assert_eq!(&out[..2], &[0xab, 0xcd]);
            assert_eq!(&out[2..22], &origin);
            assert_eq!(out[22], 0);
            assert_eq!(&out[23..23 + length.len()], length);
            assert_eq!(&out[23 + length.len()..], payload);
            assert_eq!(out.len(), size + 2);
            append_opaque(&mut out, &origin, &[]).unwrap();
            let frame = decode_prefix(&out[2..]).unwrap();
            assert_eq!(frame.payload, payload);
            assert_eq!(frame.remaining.len(), 22);
            assert_eq!(decode_prefix(frame.remaining).unwrap().payload, &[]);
        }
    }
}

#[test]
fn mutated_length_exceeds_actual_span() {
    let mut out = Vec::new();
    append_opaque(&mut out, &[9; 20], &[42; 251]).unwrap();
    assert_eq!(decode_prefix(&out).unwrap().payload.len(), 251);
    out[23] = 1; // little-endian 0x00fb -> 0x01fb
    assert_eq!(decode_prefix(&out), Err(Error::IncompletePayload));
}
