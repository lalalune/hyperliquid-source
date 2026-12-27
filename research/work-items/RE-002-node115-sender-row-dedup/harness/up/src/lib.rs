//! The crate that drops a sender first: the slow part of the shared-pointer drop is made here, and the users of this crate call it through the GOT.
pub type Tx = tokio::sync::mpsc::Sender<Vec<u8>>;
#[inline(never)]
pub fn close(tx: Tx) { drop(tx); }
