#![forbid(unsafe_code)]
#[path = "../../../RE-012-node115-runtime-high-nv-reject/model/src/lib.rs"]
pub mod payload;
use payload::{Body, Row};
use std::sync::Arc;
#[cfg(not(feature = "swapped"))]
pub struct CachePair(pub Arc<Body>, pub Arc<Vec<Row>>);
#[cfg(feature = "swapped")]
pub struct CachePair(pub Arc<Vec<Row>>, pub Arc<Body>);
#[inline(never)]
pub fn pin_pair() -> *const () {
    std::ptr::drop_in_place::<CachePair> as *const ()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owners_follow_cache_pair_order() {
        assert_eq!(std::mem::size_of::<CachePair>(), 16);
        assert_eq!(std::mem::offset_of!(CachePair, 0), 0);
        assert_eq!(std::mem::offset_of!(CachePair, 1), 8);
        assert_eq!(std::mem::size_of::<Body>() + 16, 0x368);
        assert_eq!(std::mem::size_of::<Row>(), 40);
    }
}
