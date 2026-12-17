#![forbid(unsafe_code)]
//! RE-008, node #115. The reference adapters use the observed widths.
//! The 32-byte and 20-byte fields carry no inferred business names.
#[path = "../RE-008-node115-consensus-staking-logic-byte-matches/fmt_pic.rs"]
pub mod messages;
use std::fmt::{self, Debug, Display, LowerHex};

pub struct Bytes<const N: usize>(pub [u8; N]);

#[inline(always)]
fn hex(bytes: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    if f.alternate() {
        f.write_str("0x")?;
    }
    for n in bytes {
        write!(f, "{n:02x}")?;
    }
    Ok(())
}

impl LowerHex for Bytes<32> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex(&self.0, f)
    }
}

impl LowerHex for Bytes<20> {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex(&self.0, f)
    }
}

impl Display for Bytes<20> {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:#x}")
    }
}

pub fn digest(v: &&Bytes<32>, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let v = *v;
    write!(f, "{v:#x}")
}

pub fn field(v: &Bytes<20>, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{}", *v)
}

pub fn decimal(v: &&u64, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    Debug::fmt(v, f)
}

pub fn message(v: &&messages::MsgKind, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    Debug::fmt(v, f)
}

#[allow(dead_code)]
fn main() {
    std::hint::black_box((
        digest as *const (),
        field as *const (),
        decimal as *const (),
        message as *const (),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn widths_and_prefixes() {
        let mut value = Bytes([0u8; 32]);
        value.0[0] = 15;
        value.0[31] = 0xaf;
        assert_eq!(format!("{value:#x}"), format!("0x0f{}af", "00".repeat(30)));
        assert_eq!(format!("{:x}", Bytes([0; 20])), "00".repeat(20));
        assert_eq!(
            Bytes([255; 20]).to_string(),
            "0x".to_owned() + &"ff".repeat(20)
        );
    }
}
