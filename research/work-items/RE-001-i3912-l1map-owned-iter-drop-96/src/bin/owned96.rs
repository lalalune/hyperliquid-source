//! RE-001 3912 probe (MIT): drop glue of the owning L1Map iterator over 96-byte rows.
//! The probe is the l1map_operations_string bin of RE-001-node115-alt-l1map-ops (same L1Map, layouts and
//! profile) plus the owning iterator. The row types are layout stand-ins (24-byte key, 72-byte value);
//! only the enum shape, the 0x60 row stride and an out-of-line slice drop that may unwind are evidenced.
#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../layouts.rs"]
mod layouts;

operations! {
    b16: String => Bytes<16>;
    a28b: String => Pair<Bytes<20>, u64>;
    s3: String => (String, String, String);
    ostr: String => Option<String>;
    b20: String => Bytes<20>;
}

/// The iterator of an owned L1Map, ring arm first. Tag 2 at offset 0 selects the ring arm, in #115 and here.
pub enum Owned<K, V> {
    Small(std::collections::vec_deque::IntoIter<(K, V)>),
    Large(std::collections::btree_map::IntoIter<K, V>),
}

pub type Rows = Owned<String, (String, String, String)>;

/// Two users that keep drop_in_place::<Rows> out of line.
pub fn drop_boxes(a: Box<Rows>, b: Box<Rows>, c: Vec<Rows>) {
    drop(a);
    drop(c);
    drop(b);
}

pub fn drop_opt(a: Option<Rows>, b: (u64, Rows)) -> u64 {
    drop(a);
    b.0
}

#[used]
static KEEP_OPT: [fn(Option<Rows>, (u64, Rows)) -> u64; 1] = [drop_opt];
#[used]
static KEEP_BOXES: [fn(Box<Rows>, Box<Rows>, Vec<Rows>); 1] = [drop_boxes];
