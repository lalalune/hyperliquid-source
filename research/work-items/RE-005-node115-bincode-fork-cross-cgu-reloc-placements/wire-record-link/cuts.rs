include!("wire.rs");

#[test]
fn every_cut_and_limit() {
    for extra in 0..=1 {
        let head = 20 + extra;
        let charge = 20 + 8 * extra;
        let mut wire: Vec<u8> = (0..(head + 9) as u8).collect();
        wire[head + 8] = 255;
        for cut in 0..=wire.len() {
            for limit in 0..=charge + 65 {
                let mut d = DecoderImpl {
                    config: Configuration { limit: Some(limit) },
                    bytes_read: 0,
                    reader: SliceReader {
                        slice: &wire[..cut],
                    },
                };
                let result = if extra == 0 {
                    addr_sig(&mut d).map(|x| (x.a.0 .0, x.rest.r, x.rest.s, x.rest.v))
                } else {
                    addr_u64_sig(&mut d).map(|x| {
                        assert_eq!(x.rest.n, 20);
                        (x.a.0 .0, x.rest.sig.r, x.rest.sig.s, x.rest.sig.v)
                    })
                };
                // (cumulative claim, start of field, number of literal bytes)
                let stages = [
                    (20, 0, 20),
                    (charge, 20, extra),
                    (charge + 32, head, 4),
                    (charge + 64, head + 4, 4),
                    (charge + 65, head + 8, 1),
                ];
                let stop = stages
                    .into_iter()
                    .find(|&(count, start, n)| limit < count || cut < start + n);
                if let Some((count, start, _)) = stop {
                    assert_eq!(d.bytes_read, count);
                    if limit < count {
                        assert!(matches!(result, Err(DecodeError::LimitExceeded)));
                        assert_eq!(d.reader.slice, &wire[start..cut]);
                    } else {
                        let missing = if start == 0 { 20 - cut } else { 1 };
                        assert!(
                            matches!(result,Err(DecodeError::UnexpectedEnd{additional}) if additional==missing)
                        );
                        assert_eq!(
                            d.reader.slice,
                            if start == 0 { &wire[..cut] } else { &[][..] }
                        );
                    }
                } else {
                    let (a, r, s, v) = result.unwrap();
                    assert_eq!(a, wire[..20]);
                    assert_eq!(r, std::array::from_fn(|i| (head + i) as u64));
                    assert_eq!(s, std::array::from_fn(|i| (head + 4 + i) as u64));
                    assert_eq!(v, 255);
                    assert!(d.reader.slice.is_empty());
                    assert_eq!(d.bytes_read, charge + 65);
                }
            }
        }
    }
}
