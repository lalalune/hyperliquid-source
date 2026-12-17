use std::fmt::{self, Debug, Display, Formatter};

pub struct Amount(pub f64);

impl Display for Amount {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

pub struct Hash20(pub [u8; 20]);

impl Debug for Hash20 {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        f.write_str("0x")?;
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}
