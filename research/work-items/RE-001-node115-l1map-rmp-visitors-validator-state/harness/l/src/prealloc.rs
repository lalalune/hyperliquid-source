//! Preallocation from an untrusted length hint.

/// An empty vector with room for the hinted rows, at most 1 MiB of them.
pub fn rows_with_hint<T>(hint: Option<usize>) -> Vec<T> {
    Vec::with_capacity(std::cmp::min(hint.unwrap_or(0), (1024 * 1024) / std::mem::size_of::<T>()))
}
