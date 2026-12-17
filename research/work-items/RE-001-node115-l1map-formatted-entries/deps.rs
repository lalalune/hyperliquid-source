// MIT. Formatting and writer ABI witnesses only. No filesystem operations.
#[derive(Clone, Copy, PartialOrd, Ord, PartialEq, Eq)]
pub struct Step(pub u64);
impl std::fmt::Display for Step {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
#[derive(PartialOrd, Ord, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);
impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("0x")?;
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}
pub struct Writer(pub String, [u64; 19]);
impl Writer {
    #[inline(never)]
    pub fn daily(name: &str) -> Self {
        Self(name.to_owned(), [0; 19])
    }
    #[inline(never)]
    pub fn hourly(mut self) -> Self {
        self.1[0] = 1;
        self
    }
}
