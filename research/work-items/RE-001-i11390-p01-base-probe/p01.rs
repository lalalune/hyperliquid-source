//! Stand-in types and drop users for node 115 drop glue on the rust-core-p01 list (appended to the RE-009 base crate). MIT.
use std::mem::ManuallyDrop;

/// 40-byte element: a Vec<String> at +0 and 16 bytes without drop glue (layout stand-in; real type not identified).
#[derive(serde::Deserialize)]
pub struct Row40 {
    pub names: Vec<String>,
    pub a: u64,
    pub b: u64,
}

/// Never-inlined generic drop: its body is drop_in_place::<T> inlined.
#[inline(never)]
pub fn drop_r<T>(r: &mut ManuallyDrop<T>) {
    unsafe { ManuallyDrop::drop(r) }
}

/// 0x1589080: drop_in_place::<Result<Vec<Row40>, serde_json::Error>>.
#[inline(never)]
pub fn rows(s: &str) -> bool {
    let mut r = ManuallyDrop::new(serde_json::from_str::<Vec<Row40>>(s));
    let ok = r.is_ok();
    drop_r(&mut r);
    ok
}

/// Two more users of drop_in_place::<std::io::Error> in this module keep that drop outlined (node 115 calls 0x158a3f0).
pub fn io_users(e: std::io::Error, f: std::io::Error) {
    drop_r(&mut ManuallyDrop::new(e));
    drop_r(&mut ManuallyDrop::new(Some(f)));
}


/// 0x1537f70: the IntoIter drop guard of a BTreeMap with 1-byte keys and Box<dyn Trait> values (stand-in K = u8).
#[inline(never)]
pub fn btree_dyn(m: std::collections::BTreeMap<u8, Box<dyn std::any::Any + Send>>) -> usize {
    let mut it = m.into_iter();
    let n = std::hint::black_box(it.next()).is_some() as usize;
    drop(it);
    n
}

