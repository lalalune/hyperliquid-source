use chain::locus::*;
use std::io::{self, Read};

fn main() {
    let mut rows = vec![];
    io::stdin().read_to_end(&mut rows).unwrap();
    let mut rest = &rows[..];
    while !rest.is_empty() {
        let (h, t) = rest.split_at(3);
        let (input, t) = t.split_at(h[0] as usize);
        let (ua, t) = t.split_at(32);
        let (msc, t) = t.split_at(64);
        let (expected, t) = t.split_at(0xba0);
        rest = t;
        let mut state = MapProgress {
            first: true,
            preceding: [true; 5],
            pdl: true,
            chain: None,
        };
        let (mut at, mut depth) = (1, Some(1));
        let step = state
            .resume_checked([true; 7], input, &mut at, &mut depth)
            .unwrap()
            .unwrap();
        assert_eq!((at, depth), (input.len(), Some(2)));
        let mut result = [h[2]; 0xba0];
        step.project_record(
            &mut result,
            (h[1] & 1 != 0).then(|| ua.try_into().unwrap()),
            (h[1] & 2 != 0).then(|| msc.try_into().unwrap()),
        );
        for (offset, (actual, want)) in result.iter().zip(expected).enumerate() {
            assert_eq!(actual, want, "offset {offset:x}");
        }
    }
}
