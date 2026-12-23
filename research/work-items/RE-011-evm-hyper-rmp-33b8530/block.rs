impl<'de> Deserialize<'de> for EvmBlock {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let wire = EvmBlockWire::deserialize(d)?;
        wire.try_into().map_err(de::Error::custom)
    }
}
