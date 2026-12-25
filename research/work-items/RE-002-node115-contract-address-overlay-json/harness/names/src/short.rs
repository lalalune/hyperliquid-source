//! An interned short text, in a module of its own.
use serde::{de::{Error, Visitor}, Deserialize, Deserializer};
use std::fmt;

/// A short text held in a 128-bit number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ShortString(pub u128);

impl ShortString {
    /// Stand-in for the constructor 0x1546aa0 of the node, which keeps long texts in a table. It is only called here, so its
    /// body does not take part in the comparison.
    #[inline(never)]
    pub fn new(s: &str) -> Self {
        let mut v = 0u128;
        for b in s.bytes().take(15) {
            v = v << 8 | b as u128;
        }
        ShortString(v)
    }
}

impl<'de> Deserialize<'de> for ShortString {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Text;
        impl Visitor<'_> for Text {
            type Value = ShortString;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a string")
            }
            fn visit_str<E: Error>(self, s: &str) -> Result<ShortString, E> {
                Ok(ShortString::new(s))
            }
        }
        d.deserialize_str(Text)
    }
}
