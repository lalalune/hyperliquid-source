#[derive(Clone, Copy, PartialEq)]
pub struct Address(pub H160);

#[inline(never)]
fn named_address<S: serde::Serializer>(
    serializer: S,
    name: &'static str,
    value: &H160,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_newtype_struct(name, value)
}

impl serde::Serialize for Address {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        named_address(serializer, "Address", &self.0)
    }
}
pub struct AlternateAddress(pub H160);
impl serde::Serialize for AlternateAddress {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        named_address(serializer, "AlternateAddress", &self.0)
    }
}
