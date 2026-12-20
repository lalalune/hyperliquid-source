/// Emit a label, a borrowed query and a borrowed set of reasons.
#[inline]
fn request_fields<Q: Serialize, S: Serialize>(
    self,
    fields: &(&str, &Q, &S),
) -> Result<Self::Ok, Self::Error> {
    fields.serialize(self)
}
/// Emit the two book counts followed by a borrowed diagnostic list.
#[inline]
fn pruned_fields<T: Serialize>(
    self,
    fields: &(&str, u64, u64, &Vec<T>),
) -> Result<Self::Ok, Self::Error> {
    fields.serialize(self)
}
