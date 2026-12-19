// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use std::hint::black_box;
use std::marker::PhantomData;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

struct Rows<K, V>(PhantomData<(K, V)>);

impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Visitor<'de> for Rows<K, V> {
    type Value = L1Map<K, V>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a map")
    }
    #[inline(never)]
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let limit = (1 << 20) / std::mem::size_of::<(K, V)>();
        let mut entries = Vec::with_capacity(map.size_hint().unwrap_or_default().min(limit));
        while let Some(entry) = map.next_entry()? {
            entries.push(entry);
        }
        L1Map::from_unique_rows(entries).ok_or_else(|| de::Error::custom("duplicate key"))
    }
    #[inline(never)]
    fn visit_seq<A: SeqAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let limit = (1 << 20) / std::mem::size_of::<(K, V)>();
        let mut entries = Vec::with_capacity(map.size_hint().unwrap_or_default().min(limit));
        while let Some(entry) = map.next_element()? {
            entries.push(entry);
        }
        L1Map::from_unique_rows(entries).ok_or_else(|| de::Error::custom("duplicate key"))
    }
}
type Reader<'a> = serde_json::Deserializer<serde_json::de::StrRead<'a>>;
fn read<'a, K: Deserialize<'a> + Ord, V: Deserialize<'a>>(
    d: &mut Reader<'a>,
) -> Result<L1Map<K, V>, serde_json::Error> {
    d.deserialize_any(Rows(PhantomData))
}

#[inline(never)]
fn second<'a, K: Deserialize<'a> + Ord, V: Deserialize<'a>>(
    d: &mut Reader<'a>,
) -> Result<L1Map<K, V>, serde_json::Error> {
    d.deserialize_struct("", &[], Rows(PhantomData))
}
#[cfg(control)]
use family_b::misc::DelayedAction;
use family_b::L1Map;

#[cfg(not(control))]
use family_b::{misc::DelayedActionBroadcaster, small, User};
// Only size, alignment and the out-of-line unwind edge are modeled.
// This hook does not implement Action decoding or cleanup.
#[cfg(not(control))]
#[allow(dead_code)]
#[derive(serde::Deserialize)]
#[serde(transparent)]
struct Action([u64; 30]);
#[cfg(not(control))]
impl Drop for Action {
    #[inline(never)]
    fn drop(&mut self) {
        // Preserve the Action reference across the opaque call boundary.
        std::hint::black_box(self);
        if std::hint::black_box(false) {
            panic!()
        }
    }
}
#[cfg(not(control))]
#[derive(serde::Deserialize)]
#[allow(dead_code)]
pub struct DelayedAction {
    user: User,
    action: Action,
    id: small::DelayedActionId,
    is_frontend: bool,
    expires_after: Option<u64>,
    broadcaster: DelayedActionBroadcaster,
}
use row_reads::Time;
fn main() {
    black_box(read::<(), Event> as *const ());
    black_box(read::<Time, Vec<DelayedAction>> as *const ());
    black_box(second::<Time, Vec<DelayedAction>> as *const ());
}
#[derive(serde::Deserialize)]
#[allow(dead_code)]
struct Event {
    code: u32,
    #[serde(skip)]
    cause: Option<std::io::Error>,
}
