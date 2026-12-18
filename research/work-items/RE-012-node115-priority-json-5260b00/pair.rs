#[derive(Deserialize, Eq, PartialEq, Ord, PartialOrd)]
pub enum Key {
    Ip(std::net::Ipv4Addr),
}
#[no_mangle]
#[inline(never)]
pub fn m_priority(reader: &mut crate::Reader) -> Result<small_map::SmallMap<Key, usize>, serde_json::Error> {
    small_map::SmallMap::deserialize(reader)
}
#[no_mangle]
#[inline(never)]
pub fn second(reader: &mut crate::Reader, v: small_map::de::MapVisitor<Key, usize>) -> Result<small_map::SmallMap<Key, usize>, serde_json::Error> {
    serde::Deserializer::deserialize_struct(reader, "", &[], v)
}
