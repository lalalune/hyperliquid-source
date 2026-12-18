#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Spot(pub usize);

impl<'de> Deserialize<'de> for Spot {
    #[inline(always)]
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct SpotVisitor;
        impl<'de> serde::de::Visitor<'de> for SpotVisitor {
            type Value = Spot;
            #[inline(always)]
            fn visit_u8<E: serde::de::Error>(self, byte: u8) -> Result<Spot, E> {
                Err(E::invalid_type(serde::de::Unexpected::Unsigned(u64::from(byte)), &self))
            }
            fn expecting(&self, out: &mut std::fmt::Formatter) -> std::fmt::Result {
                out.write_str("tuple struct Spot")
            }
            fn visit_newtype_struct<D: serde::Deserializer<'de>>(self, d: D) -> Result<Spot, D::Error> {
                usize::deserialize(d).map(Spot)
            }
            fn visit_seq<S: serde::de::SeqAccess<'de>>(self, mut seq: S) -> Result<Spot, S::Error> {
                let id = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(0, &"tuple struct Spot with 1 element"))?;
                Ok(Spot(id))
            }
        }
        d.deserialize_newtype_struct("Spot", SpotVisitor)
    }
}
