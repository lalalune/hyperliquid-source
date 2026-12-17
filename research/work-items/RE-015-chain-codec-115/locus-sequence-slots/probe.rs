use chain::locus::*;
use std::io::{self, Read};

fn main() {
    let mut buf = vec![];
    io::stdin().read_to_end(&mut buf).unwrap();
    let mut rest = buf.as_slice();
    while !rest.is_empty() {
        let (h, t) = rest.split_at(1);
        let (data, t) = t.split_at(h[0] as usize);
        let (ua, t) = t.split_at(32);
        let (msc, t) = t.split_at(64);
        let (want, t) = t.split_at(0xba0);
        rest = t;
        let (mut at, mut depth) = (0, Some(2));
        let slots = read_sequence_slots(
            data,
            &mut at,
            &mut depth,
            |s, p, _| {
                assert_eq!(s[*p], b'0');
                *p += 1;
                Ok(ua.try_into().unwrap())
            },
            |s, p, _| {
                for _ in 0..7 {
                    assert_eq!(&s[*p..*p + 2], b",0");
                    *p += 2;
                }
                Ok(())
            },
            |s, p, _| {
                assert_eq!(s[*p], b'1');
                *p += 1;
                Ok(msc.try_into().unwrap())
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!((at, depth), (data.len(), Some(3)));
        let mut actual = [0x55; 0xba0];
        slots.project_record(&mut actual);
        for (j, (a, b)) in actual.iter().zip(want).enumerate() {
            assert_eq!(a, b, "offset {j:x}");
        }
    }
}
