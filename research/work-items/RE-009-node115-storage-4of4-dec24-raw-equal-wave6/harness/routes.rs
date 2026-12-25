//! Route of a storage table: the source shape of RE-009-i3910-route-release-shape, with the writer drop of
//! RE-008-node115-consensus-nested-future-drop-bytes (0x2df9c40) and the tree of 0x247e4e0. Names are inferred.
//! One module each, so that rustc gives the tree a codegen unit in which its drop compiles as in #115.
use std::hint::black_box;

pub mod tree {
    use std::{collections::BTreeMap, hint::black_box};
    pub type Rows = BTreeMap<[u64; 7], [u64; 2]>;
    #[inline(never)]
    pub fn hold(m: Rows) -> usize { let n = m.len(); drop(black_box(m)); n }
    #[inline(never)]
    pub fn cut(m: &mut Option<Rows>) { *m = None; }
}
pub mod writer {
    use std::collections::{BTreeMap, HashMap};
    use up::Buffer;
    /// Stand-in for the opened file; its drop stays out of line.
    pub struct Open { pub names: Vec<String>, pub map: BTreeMap<u64, String>, pub rows: HashMap<u64, Vec<u64>> }
    pub struct Lazy { pub open: Option<Open>, pub path: String, pub buffer: Buffer }
    #[inline(never)]
    pub fn finish(l: Lazy) -> usize { l.path.len() }
    #[inline(never)]
    pub fn shut(l: Open) -> usize { l.names.len() }
}
pub mod table {
    use std::sync::Arc;
    use up::Db;
    pub struct Table { pub prefix: Vec<u8>, pub db: Arc<Db>, pub kind: u8 }
    pub enum Writer { Disabled, Daily(crate::writer::Lazy), Pending }
    pub struct Route { pub table: Table, pub writer: Writer, pub pending: Option<crate::tree::Rows> }
}
pub use table::*;

pub fn roots() {
    black_box((tree::hold as *const (), tree::cut as *const (), writer::finish as *const (), writer::shut as *const ()));
    black_box(std::ptr::drop_in_place::<Route> as *const ());
    black_box(std::ptr::drop_in_place::<writer::Lazy> as *const ());
    black_box(std::ptr::drop_in_place::<writer::Open> as *const ());
}
