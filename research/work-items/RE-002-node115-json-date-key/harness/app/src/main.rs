//! A map with a date wrapper as its key, read from JSON (0x2c7f890). Compiled only, never linked or run.
use chrono::NaiveDate;
use serde_core::{Deserialize, Deserializer};
use std::{collections::BTreeMap, hint::black_box};

#[global_allocator]
static ALLOCATOR: jem_alloc::JemAlloc = jem_alloc::JemAlloc;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Day(NaiveDate);

impl<'de> Deserialize<'de> for Day {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        NaiveDate::deserialize(deserializer).map(Day)
    }
}

#[cfg(not(neg_plain_key))]
type Key = Day;
#[cfg(neg_plain_key)]
type Key = NaiveDate;

#[inline(never)]
fn read(text: &str) {
    let _ = black_box(serde_json::from_str::<BTreeMap<Key, u64>>(text));
}

fn main() {
    read(&std::env::args().next().unwrap());
}
