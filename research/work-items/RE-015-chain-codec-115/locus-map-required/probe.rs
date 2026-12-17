use chain::locus::*;
use std::io::{self, Read};

fn main() {
    let mut rows = vec![];
    io::stdin().read_to_end(&mut rows).unwrap();
    let mut rest = &rows[..];
    while !rest.is_empty() {
        let (h, t) = rest.split_at(8);
        let (input, t) = t.split_at(h[0] as usize);
        let (message, t) = t.split_at(h[7] as usize);
        rest = t;
        let mut state = MapProgress {
            first: true,
            preceding: core::array::from_fn(|i| h[1] >> i & 1 != 0),
            pdl: h[1] & 32 != 0,
            chain: None,
        };
        let tail = core::array::from_fn(|i| h[2] >> i & 1 != 0);
        let (mut at, mut depth) = (1, Some(6));
        let result = state
            .resume_checked(tail, input, &mut at, &mut depth)
            .unwrap();
        assert_eq!(
            (at, depth, state.chain.unwrap().tag()),
            (input.len() - 1, Some(h[4]), h[3])
        );
        match result {
            Ok(MapStep::Complete(name)) => assert_eq!((name.tag(), message.len()), (h[3], 0)),
            Err(LocusError {
                diagnostic: Diagnostic::Message(s),
                line,
                column,
            }) => {
                assert_eq!(s.as_bytes(), message);
                assert_eq!(
                    (line as usize, column as usize),
                    (h[5] as usize, h[6] as usize)
                );
            }
            _ => panic!(),
        }
    }
}
