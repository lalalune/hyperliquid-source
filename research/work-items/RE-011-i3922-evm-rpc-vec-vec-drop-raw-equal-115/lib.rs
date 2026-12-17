//! Clean-room safe Rust reconstruction of node #115 `evm-rpc` (#3922)
//! `core::ptr::drop_in_place::<Vec<Vec<[u8; 256]>>>` at both CGU copies:
//! - `0x14528e0..0x1452960` (128 B, CGU 0)
//! - `0x29f2cc0..0x29f2d40` (128 B, CGU 1)
//!
//! Independently authored with `#![forbid(unsafe_code)]`.
#![forbid(unsafe_code)]

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Forces monomorphization of `core::ptr::drop_in_place::<Vec<Vec<[u8; 256]>>>` via `Any` vtable.
pub fn box_vec_vec_256(v: Vec<Vec<[u8; 256]>>) -> Box<dyn core::any::Any> {
    Box::new(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boxes_and_drops_empty_and_populated_vec_vec_256() {
        let empty = box_vec_vec_256(Vec::new());
        assert!(empty.downcast_ref::<Vec<Vec<[u8; 256]>>>().unwrap().is_empty());

        let populated = box_vec_vec_256(vec![vec![[0xa5u8; 256]; 3], Vec::new(), vec![[0x5au8; 256]]]);
        let inner = populated.downcast_ref::<Vec<Vec<[u8; 256]>>>().unwrap();
        assert_eq!(inner.len(), 3);
        assert_eq!(inner[0].len(), 3);
        assert!(inner[1].is_empty());
        assert_eq!(inner[2][0], [0x5au8; 256]);
        drop(populated);
    }
}
