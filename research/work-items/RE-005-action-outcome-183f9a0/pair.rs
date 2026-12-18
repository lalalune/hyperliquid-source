#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct UnvalidatedOutcomeNameAndDescription(pub UnvalidatedString, pub UnvalidatedString);

impl<'de> Deserialize<'de> for UnvalidatedOutcomeNameAndDescription {
    #[inline(always)]
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        struct Pair;
        impl<'de> serde::de::Visitor<'de> for Pair {
            type Value = UnvalidatedOutcomeNameAndDescription;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("tuple struct UnvalidatedOutcomeNameAndDescription")
            }
            #[inline(always)]
            fn visit_u8<E: serde::de::Error>(self, byte: u8) -> Result<Self::Value, E> {
                Err(E::invalid_type(serde::de::Unexpected::Unsigned(u64::from(byte)), &self))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut fields: A) -> Result<Self::Value, A::Error> {
                use serde::de::Error;
                let name = fields.next_element()?.ok_or_else(|| A::Error::invalid_length(0, &self))?;
                let description = fields.next_element()?.ok_or_else(|| A::Error::invalid_length(1, &self))?;
                Ok(UnvalidatedOutcomeNameAndDescription(name, description))
            }
        }
        input.deserialize_tuple_struct("UnvalidatedOutcomeNameAndDescription", 2, Pair)
    }
}
