use serde::{
    Serialize, Serializer,
    ser::{SerializeMap, SerializeStruct},
};
use serde_json::ser::{CompactFormatter, Compound};
use std::hint::black_box;
type Fields<'a> = Compound<'a, &'a mut Vec<u8>, CompactFormatter>;
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[derive(Serialize)]
enum Class {
    Normal,
    Fallback,
}
#[derive(Serialize)]
struct Inputs([u64; 4]);
#[derive(Serialize)]
struct Oracle([u64; 12]);
#[repr(C)]
struct Event {
    mark: Inputs,
    spot: Inputs,
    external: Inputs,
    oracle: Oracle,
    class: Class,
}
#[inline(never)]
fn write_oracle<R: SerializeStruct>(rec: &mut R, values: &Oracle) -> Result<(), R::Error> {
    rec.serialize_field("oracle_pxs", values)
}
impl Serialize for Event {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut rec = s.serialize_struct("Event", 5)?;
        rec.serialize_field("update_class", &self.class)?;
        rec.serialize_field("mark_px_inputs", &self.mark)?;
        rec.serialize_field("spot_px_inputs", &self.spot)?;
        rec.serialize_field("external_perp_px_inputs", &self.external)?;
        write_oracle(&mut rec, &self.oracle)?;
        rec.end()
    }
}
fn main() {
    black_box(Fields::serialize_entry::<str, Vec<Event>> as *const ());
    black_box(Vec::<u64>::reserve as *const ());
}
