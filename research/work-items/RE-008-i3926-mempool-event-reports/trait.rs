/// Emit two typed identifiers between the event name and its status.
#[inline]
fn tx_fields<A: Serialize, B: Serialize>(
    self,
    parts: &(&str, A, B, &str),
) -> Result<Self::Ok, Self::Error> {
    parts.serialize(self)
}

/// Emit an eviction key followed by the display text.
#[inline]
fn evict_fields<A: Serialize>(self, parts: &(&str, A, String)) -> Result<Self::Ok, Self::Error> {
    parts.serialize(self)
}

/// Emit the registration key and the borrowed outcome.
#[inline]
fn block_fields<A: Serialize, B: Serialize>(
    self,
    parts: &(&str, A, &B),
) -> Result<Self::Ok, Self::Error> {
    parts.serialize(self)
}

/// Emit a label followed by references to the missing hashes.
#[inline]
fn list_fields<T: Serialize>(self, parts: &(&str, &Vec<&T>)) -> Result<Self::Ok, Self::Error> {
    parts.serialize(self)
}
