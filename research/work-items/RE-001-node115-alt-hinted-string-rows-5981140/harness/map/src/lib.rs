//! MessagePack reader of a map with unique keys. Only the buffer for the rows differs from the reader in `state_map_b`.
mod buffer;
mod read;
pub use read::Rows;
