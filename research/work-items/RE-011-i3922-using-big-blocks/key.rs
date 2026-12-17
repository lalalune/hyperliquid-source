    #[allow(dead_code)]
    enum JsonStorageKey {
        Fixed(alloy_primitives::B256),
        Quantity(U256),
    }
    impl<'de> serde::Deserialize<'de> for JsonStorageKey {
        fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
            use serde::__private229::de::{ContentVisitor, ContentRefDeserializer};
            use serde::de::{Error, DeserializeSeed};
            let content = ContentVisitor::new().deserialize(de)?;
            let view = ContentRefDeserializer::<D::Error>::new(&content);
            if let Some(v) = alloy_primitives::B256::deserialize(view).map(Self::Fixed).ok() {return Ok(v);}
            if let Some(v) = U256::deserialize(view).map(Self::Quantity).ok() {return Ok(v);}
            Err(D::Error::custom("data did not match any variant of untagged enum JsonStorageKey"))
        }
    }
