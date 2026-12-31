//! Clean-room layout and deserialization model for the Perp slab JSON
//! `Entry<BookOrder>` reader at `0x4219d90..0x421a13b` in Linux x86-64 node #115.
//! Static object-file comparison only; no parser or binary is executed.
use serde::Deserialize;

const WORDS: usize = if cfg!(narrow) { 5 } else { 6 };

#[derive(Deserialize)]
pub enum Entry<T> {
    Vacant(usize),
    Occupied(T),
}

// 272-byte (0x110) layout model matching the observed BookOrder copy width,
// owning vector drop offsets (+0x50, +0x78), and 20 observed JSON field names.
// The Rust field types are layout stand-ins rather than claims about internal
// application types.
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

// Keep the serde_json::Error drop glue addressable (node #115 0x42327b0).
#[cfg(not(no_error_drop))]
#[no_mangle]
pub fn error_drop() -> unsafe fn(*mut serde_json::Error) {
    std::ptr::drop_in_place::<serde_json::Error>
}

// Keep drop_in_place::<BookOrder> addressable out-of-line (node #115 0x4234100),
// matching the Perp slab entry's inlined Entry::Vacant discriminant check.
#[cfg(not(no_book_order_drop))]
#[no_mangle]
pub fn book_order_drop() -> unsafe fn(*mut BookOrder) {
    std::ptr::drop_in_place::<BookOrder>
}
