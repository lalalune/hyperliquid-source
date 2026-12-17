use std::fmt;
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct Hash(pub [u8; 32]);
impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?
        }
        Ok(())
    }
}
