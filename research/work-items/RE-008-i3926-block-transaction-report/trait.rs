/// Emit a label and an ordered list of block and transaction key references.
#[inline]
fn received_groups<'entry, K: Serialize>(
    self,
    fields: &(&str, &Vec<(&'entry K, Vec<&'entry K>)>),
) -> Result<Self::Ok, Self::Error> {
    fields.serialize(self)
}
