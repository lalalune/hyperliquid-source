use bincode_fork::{de::ReplayWire, enc::encode_to_vec_sized, *};

fn check(input: &[u8], limit: u64, initial: u64) -> bool {
    let mut d = DecoderImpl::with_initial_bytes_read(
        SliceReader::new(input),
        standard().with_limit_bytes(limit),
        initial,
    );
    let got = ReplayWire::decode_with_calendar(&mut d, |day| {
        assert_eq!(day, 719163);
        (1970 << 13) | 26
    });
    let mut suffix = input;
    let mut charged = initial;
    let expected = client::decode_replay_frame(&mut suffix, limit, &mut charged);
    assert_eq!(
        (got.is_ok(), d.reader().remaining().len(), d.bytes_read()),
        (expected.is_ok(), suffix.len(), charged),
        "len {} limit {limit} initial {initial} {:?} {:?}",
        input.len(),
        got.as_ref().err(),
        expected.as_ref().err()
    );
    if let Ok(value) = expected {
        let bytes = encode_to_vec_sized(&got.unwrap(), standard()).unwrap();
        assert_eq!(bytes, writer::encode_replay_payload(&value).unwrap());
        assert_eq!(bytes, input[..input.len() - suffix.len()]);
        return true;
    }
    false
}

fn main() {
    let mut nested = vec![0; 73];
    nested[72] = 1;
    nested.extend([0; 32]);
    nested.extend([1, 42]);
    nested.extend([0; 38]);
    nested.extend([0, 0]);
    nested.extend([0; 38]);
    nested.extend([1, 2]);
    for n in [3, 5] {
        nested.extend([n; 32]);
        nested.push(n);
        nested.extend(0..n);
    }
    let mut trials = 0;
    let mut accepted = 0;
    for wire in [
        nested,
        vec![0; 74],
        [vec![0; 73], vec![1, 0]].concat(),
        vec![1, 3, 255, 254, 253],
    ] {
        assert!(check(&wire, 1000, 0));
        for cut in 0..=wire.len() {
            for limit in 0..=700 {
                accepted += check(&wire[..cut], limit, 7) as usize;
                trials += 1;
            }
            assert!(!check(&wire[..cut], u64::MAX, u64::MAX - 3));
        }
    }
    println!("trials={trials} accepted={accepted}");
    for (n, prefix) in [
        (0, vec![0]),
        (1, vec![1]),
        (250, vec![250]),
        (251, vec![251, 251, 0]),
        (65535, vec![251, 255, 255]),
        (65536, vec![252, 0, 0, 1, 0]),
    ] {
        let mut wire = vec![1];
        wire.extend(prefix);
        wire.extend(vec![0xfc; n]);
        wire.push(42);
        assert!(check(&wire, 12 + n as u64, 0));
        assert!(!check(&wire, 11 + n as u64, 0));
        assert!(!check(&wire[..wire.len() - 2], 12 + n as u64, 0));
        println!("tx length {n} passed");
    }
}
