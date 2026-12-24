// MIT. Rebuild of node #115 0x3be4ba0 (1163 B): convert an owned size
// text to a u64 with eight decimals. The text must parse both as an exact
// rust_decimal 1.36.0 Decimal and as an f64, and the f64 wire text (0x1506710)
// must equal the normalized decimal's Display text. The original (not the
// normalized) decimal is then scaled by 0x421e9d0 with mode 0 and 8 digits,
// and the result must be below i64::MAX. Every local failure is the unit
// L1Error variant 0xac; a scaler error is passed through.
//
// Names are ours. Callers: the four TWAP field readers (through GOT slot
// 0x64e4d00, RE-006-twap-content-2037380) and the trailing-stop handler
// (RE-010-node115-trailing-stop-handler).
//
// Build devices, not claims about the node source layout:
// - L1Error (ext/src/err.rs) is the repo layout model used by
//   RE-010-node115-action-dispatch-hash32-parse-44daf80, with Bad = 0xac.
// - wire_size and scale live in the ext crate so they are GOT calls.
// - fixed() takes the decimal by value, so the scaler gets a pointer to a
//   fresh copy and the parsed decimal stays in registers, as in #115.
use ext::err::L1Error;
use rust_decimal::Decimal;
use std::hint::black_box;

pub mod sz {
    use ext::err::L1Error;
    use ext::{scale, wire_size};
    use rust_decimal::Decimal;

    #[inline]
    fn fixed(d: Decimal, digits: u8) -> Result<u64, L1Error> {
        scale(&d, false, digits)
    }

    #[inline(never)]
    pub fn sz_from_text(text: String) -> Result<u64, L1Error> {
        let decimal = Decimal::from_str_exact(&text).map_err(|_| L1Error::Bad)?;
        let value = text.parse::<f64>().map_err(|_| L1Error::Bad)?;
        if wire_size(value) != decimal.normalize().to_string() {
            return Err(L1Error::Bad);
        }
        let v = fixed(decimal, 8)?;
        (v < i64::MAX as u64).then_some(v).ok_or(L1Error::Bad)
    }
}

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn sink(e: Result<u64, L1Error>) -> u64 {
    match e {
        Ok(v) => v,
        Err(_) => black_box(0),
    }
}

fn main() {
    let f = black_box(sz::sz_from_text as fn(String) -> Result<u64, L1Error>);
    let s = black_box(String::from("1.5"));
    println!("{}", sink(f(s.clone())));
    println!("{}", sink(black_box(Err(L1Error::S1(s.clone())))));
    println!("{}", sink(black_box(Ok(black_box(Decimal::ONE).mantissa() as u64))));
}
