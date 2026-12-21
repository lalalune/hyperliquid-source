/// Open the five-field commit tuple in the caller's slot. On success
/// the slot holds the same tuple writer that emitted the first label.
fn start_sequence(
    self,
    out: &mut Option<Self::SerializeTuple>,
    label: &&str,
) -> Result<(), Self::Error> {
    *out = Some(self.serialize_tuple(5)?);
    SerializeTuple::serialize_element(out.as_mut().unwrap(), *label)
}
