//! Hex address text.
use h160::H160;

macro_rules! err {
    ($($t:tt)*) => { anyhow::anyhow!("{}", crate::limited::LimitedDisplay(format_args!($($t)*))) };
}

/// A 20-byte address in hexadecimal. A longer text is accepted when everything before the last 40 characters is '0'.
#[inline(never)]
pub fn parse_address(s: &str) -> anyhow::Result<H160> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.len() < 40 {
        return Err(err!("string too short to be Address"));
    }
    let n = s.len() - 40;
    let pad = s.get(..n).ok_or_else(|| anyhow::anyhow!("invalid Address"))?;
    if pad.chars().all(|c| c == '0') {
        let digits = s.get(n..).ok_or_else(|| anyhow::anyhow!("invalid Address"))?;
        Ok(digits.parse::<H160>()?)
    } else {
        Err(err!("leading characters of Address string must be '0'"))
    }
}
