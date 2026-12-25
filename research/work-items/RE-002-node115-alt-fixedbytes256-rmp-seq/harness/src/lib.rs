#[inline(never)]
pub fn byte(buf: &[u8]) -> Result<u8, rmp_serde::decode::Error> {
    serde::Deserialize::deserialize(&mut rmp_serde::Deserializer::from_read_ref(buf))
}
