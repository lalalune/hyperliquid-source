use chain::locus::*;
use std::io::{self, Read};
fn main() {
    let mut rows = Vec::new();
    io::stdin().read_to_end(&mut rows).unwrap();
    let mut rest = &rows[..];
    while !rest.is_empty() {
        let (h, t) = rest.split_at(9);
        let (data, t) = t.split_at(h[0] as usize);
        rest = t;
        let mut at = h[1] as usize;
        let mut first = h[2] != 0;
        let mut depth = Some(2);
        let (kind, l, c) = match next_map_key(data, &mut at, &mut first, &mut depth).unwrap() {
            Ok(key) => (key as usize, 0, 0),
            Err(LocusError {
                diagnostic: Diagnostic::Syntax(n),
                line,
                column,
            }) => (n, line, column),
            _ => panic!(),
        };
        assert_eq!(
            [
                at as u8,
                first as u8,
                depth.unwrap(),
                kind as u8,
                l as u8,
                c as u8
            ],
            h[3..]
        );
    }
}
