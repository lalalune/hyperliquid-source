//! MIT. Node #115 asset annotation, pretty JSON writer probe.
use serde::{ser::SerializeStruct, Serialize, Serializer};
/// Date and time of day (chrono 0.4.38 NaiveDateTime, written as ISO 8601 text).
pub type InnerTime = chrono::NaiveDateTime;
/// Fields equal to their default are left out of the record.
fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Time(pub InnerTime);

pub struct Annotation {
    pub last_update_time: Time,
    pub category: String,
    pub description: String,
    pub display_name: Option<String>,
    pub keywords: Vec<String>,
}
impl Serialize for Time {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct("Time", &self.0)
    }
}
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

impl Serialize for Annotation {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let t = &self.last_update_time;
        let n = (!is_default(t)) as usize
            + !self.category.is_empty() as usize
            + !self.description.is_empty() as usize
            + self.display_name.is_some() as usize
            + !self.keywords.is_empty() as usize;
        let mut z = s.serialize_struct("Annotation", n)?;
        if !is_default(t) {
            z.serialize_field("l", t)?;
        }
        if !self.category.is_empty() {
            z.serialize_field("c", &self.category)?;
        }
        if !self.description.is_empty() {
            z.serialize_field("d", &self.description)?;
        }
        if self.display_name.is_some() {
            z.serialize_field("n", &self.display_name)?;
        }
        if !self.keywords.is_empty() {
            z.serialize_field("k", &self.keywords)?;
        }
        z.end()
    }
}

fn main() {
    use std::hint::black_box as keep;
    type Pretty<'a> =
        &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
    keep(
        <<Pretty as serde::Serializer>::SerializeMap as serde::ser::SerializeMap>::serialize_key::<
            str,
        > as *const (),
    );
    type Map<'a> = <Pretty<'a> as serde::Serializer>::SerializeMap;
    keep(Annotation::serialize::<Pretty> as *const ());
    keep(<Map as serde::ser::SerializeMap>::serialize_entry::<str, String> as *const ());
    keep(<Map as serde::ser::SerializeMap>::serialize_entry::<str, Option<String>> as *const ());
    keep(<Map as serde::ser::SerializeMap>::serialize_entry::<str, Vec<String>> as *const ());
    keep(serde_json::to_vec_pretty::<(String, String)> as *const ());
    keep(Vec::<u8>::reserve as fn(&mut _, usize));
    keep(Vec::<u64>::reserve as fn(&mut _, usize));
}
