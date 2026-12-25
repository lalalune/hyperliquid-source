use serde::ser::SerializeStruct;
type Encoder = rmp_serde::Serializer<Vec<u8>>;
type Fields<'a> = <&'a mut Encoder as serde::Serializer>::SerializeStruct;
type Result = std::result::Result<(), rmp_serde::encode::Error>;

#[derive(serde::Serialize)]
pub struct Time(u64);

#[inline(never)]
fn stamp(fields: &mut Fields<'_>, time: &Time) -> Result {
    fields.serialize_field("timestamp", time)
}

#[inline(never)]
fn flag(fields: &mut Fields<'_>, key: &'static str, value: &bool) -> Result {
    fields.serialize_field(key, value)
}

#[no_mangle]
pub fn emit(s: &mut Encoder, time: &Time, key: &'static str, value: bool) -> Result {
    use serde::Serializer;
    let mut fields = s.serialize_struct("Order", 2)?;
    stamp(&mut fields, time)?;
    flag(&mut fields, key, &value)?;
    fields.end()
}

#[no_mangle]
pub fn reserve_orders(rows: &mut Vec<[u64; 21]>, extra: usize) {
    rows.reserve(extra)
}

#[no_mangle]
pub fn number(buf: &mut Vec<u8>, n: u64) -> Result {
    rmp::encode::write_uint(buf, n)?;
    Ok(())
}
