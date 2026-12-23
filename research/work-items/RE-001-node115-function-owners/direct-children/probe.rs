use serde::ser::SerializeStruct;
type Encoder = rmp_serde::Serializer<Vec<u8>>;
type Fields<'a> = <&'a mut Encoder as serde::Serializer>::SerializeStruct;

#[repr(C)]
pub struct Order {
    coin: String,
    condition: String,
    children: Vec<Order>,
    other: [u64; 12],
}
const _: () = assert!(std::mem::size_of::<Order>() == 168);
impl serde::Serialize for Order {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut row = s.serialize_struct("Order", 3)?;
        row.serialize_field("coin", &self.coin)?;
        row.serialize_field("triggerCondition", &self.condition)?;
        row.serialize_field("children", &self.children)?;
        row.end()
    }
}
#[inline(never)]
fn children(fields: &mut Fields<'_>, value: &Vec<Order>) -> Result<(), rmp_serde::encode::Error> {
    fields.serialize_field("children", value)
}
#[no_mangle]
pub fn emit(s: &mut Encoder, row: &Order) -> Result<(), rmp_serde::encode::Error> {
    use serde::Serializer;
    let mut obj = s.serialize_struct("Order", 1)?;
    children(&mut obj, &row.children)?;
    obj.end()
}
#[no_mangle]
pub fn reserve_orders(rows: &mut Vec<Order>, extra: usize) {
    rows.reserve(extra)
}
