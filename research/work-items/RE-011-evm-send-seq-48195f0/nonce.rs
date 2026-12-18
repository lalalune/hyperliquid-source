impl<'de> Deserialize<'de> for Nonce {
    #[inline]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct NonceVisitor;
        impl<'de> de::Visitor<'de> for NonceVisitor {
            type Value = Nonce;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("tuple struct Nonce")
            }

            fn visit_newtype_struct<T: Deserializer<'de>>(self, d: T) -> Result<Nonce, T::Error> {
                u64::deserialize(d).map(Nonce)
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut a: A) -> Result<Nonce, A::Error> {
                a.next_element()?.map(Nonce).ok_or_else(|| de::Error::invalid_length(0, &self))
            }

            #[inline(always)]
            fn visit_u8<E: de::Error>(self, v: u8) -> Result<Nonce, E> {
                Err(E::invalid_type(de::Unexpected::Unsigned(v.into()), &self))
            }
        }
        d.deserialize_newtype_struct("Nonce", NonceVisitor)
    }
}
