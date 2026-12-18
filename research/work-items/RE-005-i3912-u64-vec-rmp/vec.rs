use serde::Serializer;
use std::hint::black_box;
#[derive(serde::Serialize)]
struct Item(u64);
type Values = Vec<Item>;
fn owned(s: &Values, name: &'static str) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    let mut w = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    w.serialize_newtype_struct(name, s)?;
    Ok(w.into_inner())
}
fn borrowed(
    s: &Values,
    name: &'static str,
    dst: &mut Vec<u8>,
) -> Result<(), rmp_serde::encode::Error> {
    let mut w = rmp_serde::Serializer::new(dst).with_struct_map();
    w.serialize_newtype_struct(name, s)
}
fn main() {
    black_box(other::write as fn(&mut _, _) -> _);
    black_box(owned as fn(&_, _) -> _);
    black_box(borrowed as fn(&_, _, &mut _) -> _);
}
mod other {
    use super::*;
    use serde::ser::SerializeSeq;
    pub fn write(w: &mut Vec<u8>, x: u64) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        let mut a = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
        let mut b = rmp_serde::Serializer::new(w).with_struct_map();
        for n in [None, Some(x as usize)] {
            let mut u = a.serialize_seq(n)?;
            let mut v = b.serialize_seq(n)?;
            u.serialize_element(&x)?;
            v.serialize_element(&x)?;
            u.end()?;
            v.end()?;
        }
        Ok(a.into_inner())
    }
}
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
