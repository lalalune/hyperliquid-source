/// Emit a label followed by the borrowed block-size pairs.
#[inline]
fn borrowed_series<A: Serialize, B: Serialize>(
    self,
    parts: &(&str, &Vec<(A, B)>),
) -> Result<Self::Ok, Self::Error> {
    parts.serialize(self)
}

/// Emit a label followed by the owned timestamp and transaction pairs.
#[inline]
fn owned_series<A: Serialize, B: Serialize>(
    self,
    parts: &(&str, Vec<(A, B)>),
) -> Result<Self::Ok, Self::Error> {
    parts.serialize(self)
}
