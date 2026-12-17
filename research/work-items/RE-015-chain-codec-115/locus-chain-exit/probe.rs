use chain::{locus::*, ChainName};
use std::io::{self, Read};
fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut rest = &data[..];
    while !rest.is_empty() {
        let (header, t) = rest.split_at(18);
        let mut h = header
            .chunks_exact(2)
            .map(|b| u16::from_le_bytes(b.try_into().unwrap()) as usize);
        let (input, t) = t.split_at(h.next().unwrap());
        rest = t;
        let site = match h.next().unwrap() {
            0 => ChainSite::Map(None),
            1 => ChainSite::Sequence,
            _ => ChainSite::Map(Some(ChainName::Sandbox)),
        };
        let mut at = h.next().unwrap();
        let mut depth = u8::try_from(h.next().unwrap()).ok();
        let (kind, l, c) = match read_locus_chain(site, input, &mut at, &mut depth).unwrap() {
            Ok(name) => (50 + name.tag() as usize, 0, 0),
            Err(e) => (
                match e.diagnostic {
                    Diagnostic::Syntax(n) => n,
                    Diagnostic::Message("duplicate field `chn`") => 201,
                    Diagnostic::Message(
                        "invalid length 5, expected struct Locus with 16 elements",
                    ) => 200,
                    Diagnostic::Unknown(s) if s.contains("LOCAL") => 0,
                    Diagnostic::InvalidType(s) if s.contains("true") => 100,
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
