use core::fmt;
#[derive(Clone, Copy)]
pub struct Addr(pub [u8; 20]);
impl fmt::Display for Addr {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str("addr") }
}
