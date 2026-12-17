#![forbid(unsafe_code)]
pub use hl_nb_qtys as qtys;
pub mod nt;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);
