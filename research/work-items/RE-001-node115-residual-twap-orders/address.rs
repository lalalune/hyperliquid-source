
pub struct Address(pub H160);
#[inline(never)]
fn write_address<S: Serializer>(s: S, name: &'static str, value: &H160) -> Result<S::Ok, S::Error> {
    s.serialize_newtype_struct(name, value)
}
impl Serialize for Address {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        write_address(s, "Address", &self.0)
    }
}
pub struct Account(pub &'static str, pub H160);
impl Serialize for Account {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        write_address(s, self.0, &self.1)
    }
}
