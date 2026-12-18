#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Void {}
impl<'de> Deserialize<'de> for Void {
    #[inline]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::{Visitor, EnumAccess, Error};
        struct Never;
        impl<'de> Visitor<'de> for Never {
            type Value = Void;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("enum Void")
            }
            fn visit_enum<A: EnumAccess<'de>>(self, access: A) -> Result<Void, A::Error> {
                let (v, _) = access.variant::<Variant>()?;
                match v {}
            }
        }
        enum Variant {}
        impl<'de> Deserialize<'de> for Variant {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct Fields;
                impl<'de> Visitor<'de> for Fields {
                    type Value = Variant;
                    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                        f.write_str("variant identifier")
                    }
                    fn visit_str<E: Error>(self, v: &str) -> Result<Variant,E> {
                        Err(E::unknown_variant(v,&[]))
                    }
                }
                d.deserialize_identifier(Fields)
            }
        }
        d.deserialize_enum("Void", &[], Never)
    }
}
