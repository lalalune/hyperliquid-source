use bincode_fork::{
    decode_from_slice, encode_to_vec,
    forward::{Body, ForwardFrame},
    standard,
};
fn main() {
    let mut cases = 0;
    for n in [0usize, 1, 250, 251, 65535, 65536] {
        let mut v = vec![0x33; 20];
        v.push(0);
        match n {
            0..=250 => v.push(n as u8),
            251..=65535 => {
                v.push(251);
                v.extend((n as u16).to_le_bytes())
            }
            _ => {
                v.push(252);
                v.extend((n as u32).to_le_bytes())
            }
        }
        v.extend((0..n).map(|i| i as u8));
        v.push(255);
        for i in 0..=v.len() {
            let input = &v[..i];
            let a = old::decode_prefix(input);
            let b = decode_from_slice::<ForwardFrame>(input, standard());
            assert_eq!(a.is_ok(), b.is_ok());
            if let Ok(frame) = a {
                let (value, used) = b.unwrap();
                assert_eq!(frame.origin, &value.origin);
                assert_eq!(frame.remaining, &input[used..]);
                assert_eq!(encode_to_vec(&value, standard()).unwrap(), input[..used]);
                let Body::Opaque(data) = value.body else {
                    panic!()
                };
                assert_eq!(frame.payload, data);
            }
            cases += 1;
        }
    }
    println!("opaque prefix comparisons {cases} passed");
}
