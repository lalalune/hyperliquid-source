use node115_alt_trading_action_serialize::vote_global::Hip3BackstopLiquidatorMode;
use serde::{
    __private229::ser::content::{Content, ContentSerializer},
    Serialize,
};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Fields = Vec<(&'static str, Content)>;
#[cfg(rmp)]
type Error = rmp_serde::encode::Error;
#[cfg(not(rmp))]
type Error = serde_json::Error;

#[inline(never)]
fn serialize_field(
    fields: &mut Fields,
    #[cfg(rmp)] mode: &Option<Hip3BackstopLiquidatorMode>,
    #[cfg(not(rmp))] mode: Option<Hip3BackstopLiquidatorMode>,
) -> Result<(), Error> {
    let value = mode.serialize(ContentSerializer::<Error>::new())?;
    #[cfg(control)]
    fields.push(("m", value));
    #[cfg(not(control))]
    {
        let pair = |v| {
            let mut field = ("", v);
            field.0 = "m";
            field
        };
        fields.push(pair(value));
    }
    Ok(())
}
#[cfg(rmp)]
fn field_ref(fields: &mut Fields, mode: &Option<Hip3BackstopLiquidatorMode>) -> Result<(), Error> {
    serialize_field(fields, mode)
}

fn main() {
    #[cfg(rmp)]
    std::hint::black_box(field_ref as fn(_, _) -> _);
    #[cfg(not(rmp))]
    std::hint::black_box(serialize_field as fn(_, _) -> _);
    std::hint::black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
