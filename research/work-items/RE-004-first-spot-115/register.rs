#[path = "../../../src/node115-base/src/l1_map.rs"]
pub mod map;
use map::L1Map;
#[repr(C)]
pub struct Meta {
    spots: Vec<Spot>,
    tokens: Vec<Token>,
    gap: [usize; 87],
    flags: L1Map<usize, bool>,
}
#[repr(C)]
struct Token {
    prefix: [usize; 6],
    name: String,
    gap: usize,
    spots: Vec<usize>,
    rest: [usize; 30],
}
#[repr(C)]
// Only the twelve supplied bytes are observed. The final four bytes are padding.
#[derive(Clone, Debug, PartialEq)]
struct Spot([usize; 2], [u32; 3]);
#[repr(u16)]
#[derive(Debug, PartialEq)]
pub enum Failure {
    Zero = 0,
    Static(&'static str) = 238,
    Last([u128; 6]) = 417,
}
#[inline(always)]
fn allowed(m: &Meta, key: usize) -> bool {
    let flag = m.flags.get(&key);
    flag.is_some_and(|f| !*f)
}
#[unsafe(no_mangle)]
pub fn register(m: &mut Meta, stamp: [u32; 3], pair: [usize; 2]) -> Result<usize, Failure> {
    use Failure::Static;
    if m.spots.len() >= 99999 {
        return Err(Static("too many spots"));
    }
    let [base, quote] = pair;
    if base == quote {
        return Err(Static("cannot use same base and quote token"));
    }
    if base == 0 {
        return Err(Static("cannot use USDC as base token"));
    }
    if !allowed(m, quote) {
        return Err(Static("token is not quote token"));
    }
    let token = spot_meta::token_mut(&mut m.tokens, base);
    if m.spots.is_empty() {
        if base != 1 || token.name != "PURR" {
            return Err(Static("unexpected first spot asset"));
        }
    } else {
        if m.spots
            .iter()
            .position(|s| {
                (s.0[0] == base && s.0[1] == quote) || (s.0[1] == base && s.0[0] == quote)
            })
            .is_some()
        {
            return Err(Static("duplicate spot asset"));
        }
    }
    let i = m.spots.len();
    m.spots.push(Spot(pair, stamp));
    token.spots.push(i);
    Ok(i)
}

// A separate user keeps the flag search available for comparison.
pub fn check(m: &Meta, k: usize) -> bool {
    allowed(m, k)
}

// Another reserve path keeps finish_grow shared by both vector widths.
pub fn reserve(v: &mut Vec<usize>, n: usize) {
    v.reserve(n)
}

#[cfg(test)]
mod controls;
#[path = "l1/src/spot_meta.rs"]
mod spot_meta;
