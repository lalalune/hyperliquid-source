//! Candidate source for node #115 0x38bee80 (660 B leaf), PARTIAL: not byte-equal.
//! A 96-byte ABI head check: word 0 has 12 zero padding bytes (address),
//! word 1 is the value 0x40 (tail offset) and word 2 fits in one byte.

#[inline(always)]
fn small(w: &[u8]) -> Option<u8> {
    if w[..31].iter().all(|b| *b == 0) { Some(w[31]) } else { None }
}

#[inline(always)]
fn addr(d: &[u8]) -> bool {
    d[..12].iter().all(|b| *b == 0)
}

#[inline(never)]
pub fn head_check(d: &[u8]) -> bool {
    if d.len() < 96 {
        return false;
    }
    let a = addr(d);
    let Some(o) = small(&d[32..64]) else { return false };
    let l = small(&d[64..96]);
    (a && o == 64) & l.is_some()
}

fn main() {
    let v: Vec<u8> = std::env::args().flat_map(|a| a.into_bytes()).collect();
    println!("{}", head_check(core::hint::black_box(&v)));
}
