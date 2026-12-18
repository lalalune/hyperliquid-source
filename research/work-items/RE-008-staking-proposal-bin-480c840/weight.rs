#[derive(Clone, Copy)]
pub struct VoteWeight(pub u64);
impl<'de> Deserialize<'de> for VoteWeight {
    #[inline(always)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Weight;
        impl<'de> Visitor<'de> for Weight {
            type Value = VoteWeight;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("tuple struct VoteWeight")
            }
            #[inline(always)]
            fn visit_u8<E: de::Error>(self, n: u8) -> Result<VoteWeight, E> {
                Err(E::invalid_type(de::Unexpected::Unsigned(n.into()), &self))
            }
            fn visit_newtype_struct<S: Deserializer<'de>>(
                self,
                d: S,
            ) -> Result<VoteWeight, S::Error> {
                u64::deserialize(d).map(VoteWeight)
            }
        }
        d.deserialize_newtype_struct("VoteWeight", Weight)
    }
}
