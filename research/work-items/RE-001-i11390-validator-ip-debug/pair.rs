use std::fmt::{self, Debug};
pub struct Validator([u8; 20]);
impl Debug for Validator {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Validator({})", address::Address(address::Bytes(self.0)))
    }
}
#[unsafe(no_mangle)]
pub fn tuple<'a>(x: &'a &(Validator, base::NodeIp)) -> &'a dyn Debug {
    x
}
