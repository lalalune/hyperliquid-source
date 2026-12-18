pub enum ProposalCategory {
    Constitutional,
    Electoral,
    Ecosystem,
    Accelerated,
}
impl<'de> Deserialize<'de> for ProposalCategory {
    #[inline(always)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Category;
        impl<'de> Visitor<'de> for Category {
            type Value = ProposalCategory;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("enum ProposalCategory")
            }
            #[inline(always)]
            fn visit_u8<E: de::Error>(self, n: u8) -> Result<Self::Value, E> {
                Err(E::invalid_type(de::Unexpected::Unsigned(n.into()), &self))
            }
            fn visit_enum<A: de::EnumAccess<'de>>(self, a: A) -> Result<Self::Value, A::Error> {
                use de::VariantAccess;
                #[derive(De)]
                #[serde(variant_identifier, rename_all = "snake_case")]
                enum Kind {
                    Constitutional,
                    Electoral,
                    Ecosystem,
                    Accelerated,
                }
                let (kind, v) = a.variant::<Kind>()?;
                v.unit_variant()?;
                Ok(match kind {
                    Kind::Constitutional => ProposalCategory::Constitutional,
                    Kind::Electoral => ProposalCategory::Electoral,
                    Kind::Ecosystem => ProposalCategory::Ecosystem,
                    Kind::Accelerated => ProposalCategory::Accelerated,
                })
            }
        }
        d.deserialize_enum(
            "ProposalCategory",
            &["constitutional", "electoral", "ecosystem", "accelerated"],
            Category,
        )
    }
}
