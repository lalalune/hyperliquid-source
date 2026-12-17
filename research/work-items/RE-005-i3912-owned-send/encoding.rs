pub enum AddressEncoding {
    Hex,
    Base58,
}

impl Serialize for AddressEncoding {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Hex => s.serialize_unit_variant("AddressEncoding", 0, "hex"),
            Self::Base58 => s.serialize_unit_variant("AddressEncoding", 1, "base58"),
        }
    }
}
