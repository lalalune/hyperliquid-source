/// Write a three-element tuple with a leading string label.
#[inline]
fn serialize_tagged<K: Serialize, V: Serialize>(
    self,
    fields: &(&str, K, V),
) -> Result<Self::Ok, Self::Error> {
    let mut tuple = self.serialize_tuple(3)?;
    tuple.serialize_element(&fields.0)?;
    tuple.serialize_element(&fields.1)?;
    tuple.serialize_element(&fields.2)?;
    tuple.end()
}
