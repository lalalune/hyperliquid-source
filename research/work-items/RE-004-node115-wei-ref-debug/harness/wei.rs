// SPDX-License-Identifier: MIT
//! Debug of the Wei amount newtype of node #115 through a reference: <&Wei as Debug>::fmt at 0x43506c0.
//! The body writes the name through Name (Formatter::pad, 0x46dd7f0), then "(" and a copy of the u64 in one
//! write_fmt, then ")" with write_str. wei_ref_debug is the blanket impl Debug for &T spelled out under a fixed
//! symbol name: Debug::fmt(&**self, f) with Wei::fmt inlined.
use std::fmt;

struct Name(&'static str);
impl fmt::Display for Name {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.pad(self.0) }
}

pub struct Wei(pub u64);
impl fmt::Debug for Wei {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = Name("Wei");
        write!(f, "{}({}", name, { self.0 })?;
        write!(f, ")")
    }
}

#[no_mangle]
#[inline(never)]
pub fn wei_ref_debug(value: &&Wei, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Debug::fmt(value, f)
}
