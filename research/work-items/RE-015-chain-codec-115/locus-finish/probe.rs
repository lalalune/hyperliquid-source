use chain::{locus::*, ChainName};
use std::io::{self, Read};
fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut rest = &data[..];
    while !rest.is_empty() {
        let (header, t) = rest.split_at(20);
        let mut h = header
            .chunks_exact(2)
            .map(|b| u16::from_le_bytes(b.try_into().unwrap()) as usize);
        let (input, t) = t.split_at(h.next().unwrap());
        rest = t;
        let form = if h.next() == Some(0) {
            Container::Map
        } else {
            Container::Sequence
        };
        let mut at = h.next().unwrap();
        let mut depth = u8::try_from(h.next().unwrap()).ok();
        let visit = match h.next().unwrap() {
            0 => Ok(ChainName::Testnet),
            n => Err(LocusError {
                diagnostic: Diagnostic::Message("prior"),
                line: if n == 1 { 0 } else { 7 },
                column: 8,
            }),
        };
        let (kind, l, c) = match finish_locus(form, input, &mut at, &mut depth, visit).unwrap() {
            Ok(name) => (50 + name.tag() as usize, 0, 0),
            Err(e) => (
                match e.diagnostic {
                    Diagnostic::Syntax(n) => n,
                    Diagnostic::Message("prior") => 100,
                    _ => panic!(),
                },
                e.line,
                e.column,
            ),
        };
        for value in [at, depth.map_or(256, usize::from), kind, l, c] {
            assert_eq!(h.next(), Some(value));
        }
    }
}
