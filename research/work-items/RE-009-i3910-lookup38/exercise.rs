
#[inline(never)]
pub fn read(pin: Option<&[u8]>) -> Option<EvmTxLookup> {
    lookup(pin).ok().flatten()
}

#[inline(never)]
pub fn skip(input: &[u8]) -> Result<serde::de::IgnoredAny, rmp_serde::decode::Error> {
    let mut de = rmp_serde::Deserializer::from_read_ref(input);
    serde::Deserializer::deserialize_seq(&mut de, serde::de::IgnoredAny)
}
