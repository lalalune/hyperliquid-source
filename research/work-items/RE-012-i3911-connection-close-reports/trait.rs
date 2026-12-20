/// Write the label and a bare address.
#[inline]
fn address_bare<A: Serialize>(self, parts: &(&str, A)) -> Result<Self::Ok, Self::Error> {
    parts.serialize(self)
}
/// Write the label, address and final text.
#[inline]
fn address_message<A: Serialize, B: Serialize + AsRef<str>>(
    self,
    parts: &(&str, A, B),
) -> Result<Self::Ok, Self::Error> {
    parts.serialize(self)
}
/// Write a disconnection with the final timestamp.
#[inline]
fn address_disconnect<
    A: Serialize,
    B: Serialize + AsRef<str>,
    C: Serialize + Copy,
    D: Serialize,
>(
    self,
    parts: &(&str, A, B, C, D),
) -> Result<Self::Ok, Self::Error> {
    parts.serialize(self)
}
/// Include the request before its diagnostic text.
#[inline]
fn address_request<A: Serialize, B: Serialize, C: Serialize + AsRef<str>>(
    self,
    parts: &(&str, A, B, C),
) -> Result<Self::Ok, Self::Error> {
    parts.serialize(self)
}
