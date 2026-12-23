//! Stand-in for the node 115 base crate: only the api_secrets module (MIT).
pub mod api_secrets;
pub mod company;
#[allow(dead_code)]
pub mod artifacts;
pub use alloc_dep as _alloc;
