use alloy_eip2930::AccessListItem;
use alloy_primitives::B256;
use serde::{ser::SerializeMap, Serialize, Serializer};
use std::hint::black_box;
use std::io;
fn entry<T: Serialize>(values: Vec<T>, key: &str) -> serde_json::Result<()> {
    let mut writer = BoundedWriter::new(black_box(2000));
    let mut s = serde_json::Serializer::new(&mut writer);
    let mut m = s.serialize_map(None)?;
    m.serialize_entry(key, &values)?;
    m.end()?;
    black_box(writer.into_bytes());
    Ok(())
}

fn main() {
    retain::<B256>();
    retain::<AccessListItem>();
    let _ = entry::<AccessListItem>(black_box(vec![]), black_box("accessList"));
    let _ = entry::<B256>(black_box(vec![]), black_box("storageKeys"));
}

fn retain<T: Serialize>() {
    type S<'a> = &'a mut serde_json::Serializer<&'a mut BoundedWriter>;
    black_box(<S as Serializer>::collect_seq::<&Vec<T>> as *const ());
    black_box(<T as Serialize>::serialize::<S> as *const ());
}
