// SPDX-License-Identifier: MIT
// Independent model of the statically observed four-way formatter.
use std::fmt;
#[repr(transparent)]
pub struct Length(pub u64);
impl fmt::Display for Length {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            #[cfg(not(negative_literal))]
            0 => f.write_str("empty"),
            #[cfg(negative_literal)]
            0 => f.write_str("EMPTY"),
            u64::MAX => f.write_str("close-delimited"),
            #[cfg(not(negative))]
            18446744073709551614 => f.write_str("chunked encoding"),
            #[cfg(negative)]
            18446744073709551613 => f.write_str("chunked encoding"),
            n => write!(f, "content-length ({} bytes)", n),
        }
    }
}

fn main() { println!("{}", std::hint::black_box(Length(1))); }
