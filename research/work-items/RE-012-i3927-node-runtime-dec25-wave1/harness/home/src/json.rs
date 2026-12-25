//! JSON helpers. Stand-ins; only their use of the drop code matters.
use serde::Serialize;
use serde_json::{Map, Value};

#[derive(Serialize)]
pub struct Row {
    pub name: String,
    pub height: u64,
    pub items: Vec<u64>,
    pub flag: Option<bool>,
}
#[derive(Serialize)]
pub enum Note {
    First(Row),
    Second { row: Row, at: u64 },
    Third(u64, Row),
}

#[inline(never)]
pub fn row_value(a: &Row) -> Option<Value> {
    serde_json::to_value(a).ok()
}

#[inline(never)]
pub fn note_value(a: &Note) -> Option<Value> {
    serde_json::to_value(a).ok()
}

/// A list element that owns a JSON object. It gives the unit of the list code its own way into the map drop.
pub struct Owner(#[allow(dead_code)] Map<String, Value>);
#[inline(never)]
pub fn drop_owners(a: Vec<Owner>, b: Vec<Owner>) {
    base::work((&raw const a).cast());
    drop(a);
    base::work((&raw const b).cast());
}
