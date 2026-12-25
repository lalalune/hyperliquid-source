pub struct Cloid([u8; 16]);

impl serde::Serialize for Cloid {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 34], &self.0, s)
    }
}
type Encoder = rmp_serde::Serializer<&'static mut Buffer>;
type Fields<'a> = <&'a mut Encoder as serde::Serializer>::SerializeStruct;
#[inline(never)]
fn dynamic(
    fields: &mut Fields<'_>,
    key: &'static str,
    cloid: &Option<Cloid>,
) -> Result<(), rmp_serde::encode::Error> {
    fields.serialize_field(key, cloid)
}
#[no_mangle]
pub fn emit(
    s: &mut Encoder,
    key: &'static str,
    cloid: &Option<Cloid>,
) -> Result<(), rmp_serde::encode::Error> {
    use serde::Serializer;
    let mut fields = s.serialize_struct("Order", 1)?;
    dynamic(&mut fields, key, cloid)?;
    fields.end()
}
