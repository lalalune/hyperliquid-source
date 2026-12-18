struct Time<'a>(&'a Stamp);
impl Serialize for Time<'_> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[inline(never)]
        fn timestamp<S: Serializer>(time: &Stamp, s: S) -> Result<S::Ok, S::Error> {
            time.serialize(s)
        }
        timestamp(self.0, serializer)
    }
}
use node115_base::time::utc_now as now;
use serde::{Serialize, Serializer};

impl Serialize for Event {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut pair = serializer.serialize_tuple(2)?;
        pair.serialize_element(&Time(&self.0))?;
        pair.serialize_element(&self.1)?;
        pair.end()
    }
}

#[inline(never)]
fn write(w: &mut Writer, time: &Stamp, e: &Event) {
    if let Ok(mut text) = serde_json::to_string(e) {
        let now = *time;
        text.push('\n');
        write_record(w, &now, text.as_bytes());
    }
}

use output::write_record;
mod output {
    use super::*;
    #[inline(never)]
    pub(super) fn retain_error() {
        std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    }
    #[inline(never)]
    pub(super) fn write_record(w: &mut Writer, time: &Stamp, record: &[u8]) {
        use std::io::Write;
        if let Err(error) = writer(&mut w.0).write_all(record) {
            drop(error);
        }
        if w.1.tick(time) {
            if let Err(error) = writer(&mut w.0).flush() {
                drop(error);
            }
        }
    }
}
impl Serialize for Table {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let entries = match self {
            Table::Small(rows) => Iter::Small(rows.iter()),
            Table::Large(tree) => Iter::Large(tree.iter()),
        };
        struct Pairs<'a>(Iter<'a, String, Delay>);
        impl<'a> IntoIterator for Pairs<'a> {
            type Item = (&'a String, &'a Delay);
            type IntoIter = Iter<'a, String, Delay>;
            fn into_iter(self) -> Self::IntoIter {
                self.0
            }
        }
        serializer.collect_seq(Pairs(entries))
    }
}
