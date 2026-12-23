use node115_alt_trading_action_serialize::types::Tif;
type Encoder = rmp_serde::Serializer<Vec<u8>>;
type Status = Result<(), rmp_serde::encode::Error>;

pub enum Side { B, A }
impl serde::Serialize for Side {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(match self { Side::A => "A", Side::B => "B" })
    }
}

#[derive(serde::Serialize)]
struct Stamp(u64);

#[repr(C)]
pub struct Record {
    coin: String, condition: String, children: Vec<Record>, kind: String,
    price: Amount, size: Amount, oid: u64, time: Stamp,
    trigger: Amount, original: Amount, side: Side, active: bool,
    position: bool, reduce: bool, client: Option<Cloid>, tif: Option<Tif>,
}
const _: () = assert!(std::mem::size_of::<Record>() == 168);


#[inline(never)]
fn field<F: SerializeStruct, T: serde::Serialize>(f: &mut F, name: &'static str, value: &T) -> Result<(), F::Error> {
    f.serialize_field(name, value)
}

impl serde::Serialize for Record {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut f = s.serialize_struct("Order", 16)?;
        f.serialize_field("coin", &self.coin)?;
        f.serialize_field("side", &self.side)?;
        f.serialize_field("limitPx", &self.price)?;
        f.serialize_field("sz", &self.size)?;
        f.serialize_field("oid", &self.oid)?;
        field(&mut f, "timestamp", &self.time)?;
        f.serialize_field("triggerCondition", &self.condition)?;
        field(&mut f, "isTrigger", &self.active)?;
        field(&mut f, "triggerPx", &self.trigger)?;
        field(&mut f, "children", &self.children)?;
        field(&mut f, "isPositionTpsl", &self.position)?;
        field(&mut f, "reduceOnly", &self.reduce)?;
        f.serialize_field("orderType", &self.kind)?;
        field(&mut f, "origSz", &self.original)?;
        field(&mut f, "tif", &self.tif)?;
        field(&mut f, "cloid", &self.client)?;
        f.end()
    }
}
#[no_mangle]
pub fn record(v: &Record, s: &mut Encoder) -> Status {
    serde::Serialize::serialize(v, s)
}
#[no_mangle]
pub fn text(buf: &mut Vec<u8>, value: &str) -> Status {
    rmp::encode::write_str(buf, value)?;
    Ok(())
}
#[no_mangle]
pub fn number(buf: &mut Vec<u8>, value: u64) -> Status {
    rmp::encode::write_uint(buf, value)?;
    Ok(())
}
#[no_mangle]
pub static TIF_WRITER: fn(&Tif, &'static mut Encoder) -> Status = serde::Serialize::serialize;
#[no_mangle]
pub fn lengths(buf: &mut Vec<u8>, n: u32) -> Status {
    rmp::encode::write_array_len(buf, n)?;
    rmp::encode::write_map_len(buf, n)?;
    Ok(())
}
#[no_mangle]
pub fn options(f: &mut <&'static mut Encoder as serde::Serializer>::SerializeStruct, k: &'static str, row: &Record) -> Status {
    field(f, k, &row.tif)?;
    field(f, k, &row.client)
}
