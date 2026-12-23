//! Stand-in for the revert error whose Display is target 0x5bd84e0 (reached through GOT slot 0x64ec268).
//! Only its placement matters here: it is the transparent payload at +0x8.
use std::fmt;
#[derive(Debug)]
pub struct RevertError {
    pub output: Option<Vec<u8>>,
}
impl fmt::Display for RevertError {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("execution reverted")?;
        if let Some(o) = &self.output {
            write!(f, ": {:?}", o)?;
        }
        Ok(())
    }
}
impl std::error::Error for RevertError {}
