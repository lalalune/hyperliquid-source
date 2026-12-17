use chain::locus::*;
use std::io::{self, Read};
fn main() {
    let mut rows = vec![];
    io::stdin().read_to_end(&mut rows).unwrap();
    let mut rest = &rows[..];
    while !rest.is_empty() {
        let (h, t) = rest.split_at(10);
        let (input, t) = t.split_at(h[0] as usize);
        let (message, t) = t.split_at(h[9] as usize);
        rest = t;
        let mut state = MapProgress {
            first: true,
            chain: None,
            preceding: core::array::from_fn(|n| h[1] & (1 << n) != 0),
            pdl: h[1] & 32 != 0,
        };
        let (mut at, mut depth) = (1, Some(5));
        let (kind, l, c) = match state.resume(input, &mut at, &mut depth).unwrap() {
            Ok(MapHandoff::Field(tag)) => (50 + tag, 0, 0),
            Ok(MapHandoff::Prefix(name)) => (70 + name.tag(), 0, 0),
            Err(e) => {
                let k = match e.diagnostic {
                    Diagnostic::Message(s) => {
                        assert_eq!(s.as_bytes(), message);
                        100
                    }
                    Diagnostic::Syntax(code) => code as u8,
                    _ => panic!(),
                };
                (k, e.line as u8, e.column as u8)
            }
        };
        assert_eq!(
            [
                at as u8,
                depth.unwrap(),
                state.first as u8,
                state.chain.map_or(4, |v| v.tag()),
                kind,
                l,
                c
            ],
            h[2..9],
            "{input:?}"
        );
    }
}
