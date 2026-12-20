/// Emit a labelled report whose payload is a reference.
#[inline]
fn report_borrowed<T: ?Sized + Serialize>(
    self,
    parts: &(&str, &T),
) -> Result<Self::Ok, Self::Error> {
    parts.serialize(self)
}

/// Emit a labelled report whose payload is inline.
#[inline]
fn report_inline<T: Serialize>(self, parts: &(&str, T)) -> Result<Self::Ok, Self::Error> {
    parts.serialize(self)
}
