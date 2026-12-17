use chain::locus::*;
use std::io::{self, Read};
fn main() {
    let mut buf = vec![];
    io::stdin().read_to_end(&mut buf).unwrap();
    let mut rest = buf.as_slice();
    while !rest.is_empty() {
        let (h, t) = rest.split_at(7);
        let (data, t) = t.split_at(h[0] as usize);
        rest = t;
        let (mut at, mut depth) = (0, Some(2));
        let result = read_sequence_chain_pdl(data, &mut at, &mut depth).unwrap();
        assert_eq!(
            (at, depth),
            (h[1] as usize, Some(if h[2] == 0 { 2 } else { 3 }))
        );
        match result {
            Ok((chain, flag)) => assert_eq!((0, chain.tag(), flag as u8), (h[2], h[5], h[6])),
            Err(e) => assert_eq!(
                e,
                LocusError {
                    diagnostic: Diagnostic::Syntax(h[2] as usize),
                    line: h[3] as usize,
                    column: h[4] as usize
                }
            ),
        }
    }
}
