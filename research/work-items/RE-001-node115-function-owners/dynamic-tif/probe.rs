type Encoder = rmp_serde::Serializer<&'static mut Buffer>;
type Fields<'a> = <&'a mut Encoder as serde::Serializer>::SerializeStruct;
#[inline(never)]
fn dynamic(
    fields: &mut Fields<'_>,
    key: &'static str,
    tif: &Option<Tif>,
) -> Result<(), rmp_serde::encode::Error> {
    fields.serialize_field(key, tif)
}
#[no_mangle]
pub fn emit(
    s: &mut Encoder,
    key: &'static str,
    tif: &Option<Tif>,
) -> Result<(), rmp_serde::encode::Error> {
    use serde::Serializer;
    let mut fields = s.serialize_struct("Order", 1)?;
    dynamic(&mut fields, key, tif)?;
    fields.end()
}
