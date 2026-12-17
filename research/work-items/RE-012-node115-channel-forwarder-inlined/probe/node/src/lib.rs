//! Edition 2024 matters here: in edition 2021 the poll is 382 bytes instead of 389.
unsafe extern "Rust" {
    fn release(p: *mut u8, kind: u32);
}

pub mod node;
pub mod channel;
pub mod users;
#[cfg(feature = "list")]
pub mod senders;
