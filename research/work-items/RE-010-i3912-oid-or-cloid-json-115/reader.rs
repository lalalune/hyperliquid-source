pub enum OidOrCloid {
    Oid(Oid),
    Cloid(Cloid),
}

impl<'de> Deserialize<'de> for OidOrCloid {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::__private229::de::{ContentRefDeserializer, ContentVisitor};
        use serde::de::DeserializeSeed;

        let content = ContentVisitor::new().deserialize(d)?;
        let de = ContentRefDeserializer::<D::Error>::new(&content);
        // Probe control. Project the known variant after mapping to the enum
        // so that the success path writes a constant discriminant.
        if let Ok(found) = Oid::deserialize(de).map(Self::Oid) {
            if let Self::Oid(id) = found {
                return Ok(Self::Oid(id));
            }
        }
        if let Ok(found) = Cloid::deserialize(de).map(Self::Cloid) {
            return Ok(found);
        }
        Err(de::Error::custom(
            "data did not match any variant of untagged enum OidOrCloid",
        ))
    }
}
