//! Error type and clearinghouse lookup, kept apart from the iterator step so that both use their own copy of the drop glue.
pub mod err;
pub mod dex_registry {
    pub mod clearinghouses;
}
