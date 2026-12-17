// MIT. Runs only rebuilt Rust, never captured machine code.
#[path = "probe.rs"]
mod probe;
use node115_assets::{MetaError, SpotAsset, SpotMeta, SpotPairMeta, SpotTokenMeta, Token};
use std::io::{self, BufRead, Write};
fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let v: Vec<u64> = line.split_whitespace().map(|x| x.parse().unwrap()).collect();
        let (a, b, size, wei, mode) = (v[0],v[1],v[2] as u8,v[3] as u8,v[4]);
        let token = SpotTokenMeta { sz_decimals: size, wei_decimals: wei };
        // The base token is deliberately invalid; this helper accesses only quote.
        let mut meta = SpotMeta::new(vec![SpotPairMeta { base: Token(u64::MAX), quote: Token(0) }],vec![token]);
        if mode == 1 { meta.universe.clear(); }
        if mode == 2 { meta.tokens.clear(); }
        let result = meta.scaled_product(SpotAsset(0), a, b);
        if let Ok(value) = result {
            let native_view = probe::Meta {
                pairs: vec![[usize::MAX,0,0,0]],
                tokens: vec![probe::Token { opaque: [0;9], size, wei, tail: [0;0x158-0x4a] }],
            };
            assert_eq!(probe::scaled_product(a,b,0,&native_view),value);
        }
        match result {
            Ok(n) => writeln!(out,"{n}"),
            Err(MetaError::SpotPairOutOfBounds {..}) => writeln!(out,"pair"),
            Err(MetaError::SpotTokenOutOfBounds {..}) => writeln!(out,"token"),
            Err(MetaError::TokenDecimalUnderflow {..}) => writeln!(out,"underflow"),
            Err(MetaError::Pow10Overflow(_)) => writeln!(out,"power"),
            other => panic!("unexpected {other:?}"),
        }.unwrap();
    }
}
