//! A layout probe for the outer JSON enum reader. No parser is run.
use serde::Deserialize;

const WORDS: usize = if cfg!(narrow) { 5 } else { 6 };

#[derive(Deserialize)]
pub enum Entry<T> {
    Vacant(usize),
    Occupied(T),
}

// The first five fields model the E1<8,2> prefix of the P02 drop probe.
// The name table is observed. The corresponding Rust payload types are stand-ins.
#[derive(Deserialize)]
#[repr(C)]
pub struct BookOrder {
    #[serde(alias = "p", rename = "prev_key")]
    pub a: Option<u64>,
    #[serde(alias = "n", rename = "next_key")]
    pub b: [u64; 8],
    #[serde(alias = "i", rename = "is_position_tpsl")]
    pub c: Vec<u64>,
    #[serde(alias = "r", rename = "resting_sz")]
    pub d: [u64; 2],
    #[serde(alias = "O", rename = "orig_sz")]
    pub e: Option<Vec<[u64; 4]>>,
    #[serde(alias = "P", rename = "priority_rate")]
    pub f: [u128; WORDS],
    #[serde(alias = "u", rename = "user")]
    pub g: u64,
    #[serde(alias = "t", rename = "tif")]
    pub h: u64,
    #[serde(alias = "c", rename = "core")]
    pub i: u64,
    #[serde(alias = "o", rename = "oid")]
    pub j: u64,
}

// Keep only the vector reader exported in the main build.
#[cfg_attr(not(export_single), inline(never))]
#[cfg_attr(export_single, no_mangle)]
pub fn read<'a>(
    d: &mut serde_json::Deserializer<serde_json::de::StrRead<'a>>,
) -> Result<Entry<BookOrder>, serde_json::Error> {
    Deserialize::deserialize(d)
}
#[no_mangle]
pub fn many<'a>(
    d: &mut serde_json::Deserializer<serde_json::de::StrRead<'a>>,
) -> Result<Vec<Entry<BookOrder>>, serde_json::Error> {
    Deserialize::deserialize(d)
}

// Keep the standard error drop glue addressable. The function pointer is never invoked.
#[cfg(not(no_error_drop))]
#[no_mangle]
pub fn error_drop() -> unsafe fn(*mut serde_json::Error) {
    std::ptr::drop_in_place::<serde_json::Error>
}
