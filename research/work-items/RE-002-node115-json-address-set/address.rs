// Model only the JSON boundary. The element reader at 0x3d41ee0 has its own
// independent comparison in RE-001-node115-fixed-bytes-readers-units.
#[cfg(not(neg_width))]
const WIDTH: usize = 20;
#[cfg(neg_width)]
const WIDTH: usize = 19;

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
#[repr(transparent)]
struct Key([u8; WIDTH]);

impl<'de> serde_core::Deserialize<'de> for Key {
    #[inline(never)]
    fn deserialize<D: serde_core::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        // Stand-in for the byte-array input form. Keep the fixed-byte decoder
        // outside the set visitor, as the independently registered callee is.
        <[u8; WIDTH] as serde_core::Deserialize>::deserialize(input).map(Self)
    }
}

// Shape of the transparent wrapper in alloy-primitives bits/macros.rs, impl_serde!
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
#[repr(transparent)]
struct Address(Key);

impl<'de> serde_core::Deserialize<'de> for Address {
    #[cfg_attr(not(neg_wrapper), inline)]
    fn deserialize<D: serde_core::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        Key::deserialize(input).map(Self)
    }
}
