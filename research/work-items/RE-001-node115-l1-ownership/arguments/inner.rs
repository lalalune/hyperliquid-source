use std::fmt::{Display, Formatter, Result};
pub struct Account(pub [u8; 20]);
impl Display for Account {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter) -> Result {
        f.write_str("0x")?;
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}
#[allow(dead_code)]
mod errors {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/action-wire/src/error_display/nested.rs"
    ));
}
pub struct Lending(pub u8);
impl Display for Lending {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter) -> Result {
        f.write_str(errors::borrow(self.0).ok_or(std::fmt::Error)?)
    }
}
