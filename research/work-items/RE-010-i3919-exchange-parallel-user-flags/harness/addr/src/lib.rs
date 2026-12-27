//! Account addresses of the harness; MIT.
#[derive(Clone, Copy, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);
/// Byte-slice equality, as fixed-hash 0.8 implements it for H160.
impl PartialEq for User {
    fn eq(&self, other: &Self) -> bool {
        self.0[..] == other.0[..]
    }
}
impl std::fmt::LowerHex for User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if f.alternate() {
            f.write_str("0x")?;
        }
        for b in &self.0 {
            write!(f, "{:02x}", b)?;
        }
        Ok(())
    }
}
impl std::fmt::Display for User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#x}", self)
    }
}
impl std::fmt::Debug for User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#x}", self)
    }
}
impl std::str::FromStr for User {
    type Err = std::num::ParseIntError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        let mut out = [0u8; 20];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(s.get(2 * i..2 * i + 2).unwrap_or("zz"), 16)?;
        }
        Ok(User(out))
    }
}
/// A part of the failure value whose drop does nothing. The string keeps the function out of the MIR of other crates.
pub struct Token;
impl Drop for Token {
    fn drop(&mut self) {
        let _keep = String::new();
    }
}
