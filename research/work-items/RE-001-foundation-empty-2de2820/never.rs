// No variant can be constructed. Reject identifiers without allocating a String.
#[derive(Eq, Ord, PartialEq, PartialOrd)]
pub enum Never {}

impl<'de> serde::Deserialize<'de> for Never {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Empty;
        enum Id {}

        impl<'de> serde::Deserialize<'de> for Id {
            #[inline]
            fn deserialize<T: serde::Deserializer<'de>>(d: T) -> Result<Self, T::Error> {
                struct Variant;
                impl<'de> serde::de::Visitor<'de> for Variant {
                    type Value = Id;

                    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                        f.write_str("a variant identifier")
                    }

                    fn visit_str<E: serde::de::Error>(self, name: &str) -> Result<Id, E> {
                        Err(E::unknown_variant(name, &[]))
                    }
                }
                d.deserialize_identifier(Variant)
            }
        }

        impl<'de> serde::de::Visitor<'de> for Empty {
            type Value = Never;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an empty enum")
            }

            fn visit_enum<A: serde::de::EnumAccess<'de>>(self, a: A) -> Result<Never, A::Error> {
                match a.variant::<Id>() {
                    Err(error) => Err(error),
                    Ok((id, _)) => match id {},
                }
            }
        }
        d.deserialize_enum("Never", &[], Empty)
    }
}
