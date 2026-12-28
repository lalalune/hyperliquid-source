#[inline(never)]
fn read_rows<V: Visitor<'static>>(d: &mut serde_json::Deserializer<serde_json::de::StrRead<'static>>, visitor: V) -> Result<V::Value, serde_json::Error> {
    d.deserialize_struct("", &[], visitor)
}
