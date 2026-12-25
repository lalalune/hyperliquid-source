//! Boundaries of the last bootstrap step: states, checkpoint selection, state tree and message.
//! Layouts only; no body here is the node's.
unsafe extern "Rust" {
    /// Opaque work that may unwind. Defined by the binary.
    fn opaque(p: *const u8);
}
#[inline(always)]
pub fn work<T>(p: &T) {
    unsafe { opaque((p as *const T).cast()) }
}

pub mod home;
pub mod message;
pub mod pair;
pub mod row;
pub mod state;
pub mod tree;
pub use {home::Home, message::Message, pair::Pair, row::Row, state::{upgrade, State, Stored}, tree::{root, tree, Hash, Tree}};
