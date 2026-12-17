use bincode_fork::{
    forward::{Body, ForwardFrame},
    *,
};
fn main() {
    let mut cases = 0;
    let mut cuts = 0;
    let data = std::fs::read_to_string(std::env::args().nth(1).unwrap()).unwrap();
    for line in data.lines().skip(1) {
        let mut cols = line.split('\t');
        let case = cols.next().unwrap();
        let hex = cols.next().unwrap();
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        // Timeout signing uses a different child, 5967d90.
        let tag = match bytes[0] {
            0 => 2,
            1 => 3,
            2 => continue,
            3 => 5,
            4 => 6,
            _ => panic!(),
        };
        let mut frame = vec![44; 20];
        frame.push(tag);
        frame.extend([1, 2, 3, 4, 5, 6, 7, 8, 255]);
        frame.extend(&bytes[1..]);
        let n = frame.len();
        frame.push(77);
        let (f, used) = decode_from_slice::<ForwardFrame>(&frame, standard()).unwrap();
        assert_eq!(used, n);
        if tag == 5 {
            let Body::Status(_, status) = &f.body else {
                panic!()
            };
            assert_eq!(
                (
                    status.word_78,
                    status.word_a4,
                    status.signed_80,
                    status.word_88
                ),
                (251, u32::MAX, i64::MIN, 1 << 32)
            );
            assert_eq!(encode_to_vec(status, standard()).unwrap(), bytes[1..]);
            assert_eq!(status.snapshot.is_none(), case == "absent");
            if case.starts_with("status") {
                let s = status.snapshot.as_ref().unwrap();
                assert_eq!(s.map_and_set.is_some(), case.as_bytes()[6] == b'1');
                assert_eq!(s.addresses.is_some(), case.as_bytes()[7] == b'1');
                assert_eq!(s.values, [([17; 20], 251), ([34; 20], u64::MAX)]);
            }
        }
        assert_eq!(encode_to_vec(&f, standard()).unwrap(), frame[..n]);
        for cut in 0..n {
            assert!(decode_from_slice::<ForwardFrame>(&frame[..cut], standard()).is_err());
            cuts += 1;
        }
        println!("{case} tag={tag} size={n}");
        cases += 1;
    }
    assert_eq!(cases, 9);
    println!("{cases} complete fixtures and {cuts} short prefixes passed");
}
