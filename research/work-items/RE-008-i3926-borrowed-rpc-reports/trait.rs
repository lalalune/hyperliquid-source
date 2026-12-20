/// Reply with a borrowed range followed by a status or an error.
#[inline]
fn reply<A: ?Sized + Serialize, B: Serialize>(
    self,
    fields: &(&str, &A, B),
) -> Result<Self::Ok, Self::Error> {
    fields.serialize(self)
}

/// Stream identifier followed by an owned diagnostic string.
#[inline]
fn note<A: Serialize>(self, fields: &(&str, A, String)) -> Result<Self::Ok, Self::Error> {
    fields.serialize(self)
}
