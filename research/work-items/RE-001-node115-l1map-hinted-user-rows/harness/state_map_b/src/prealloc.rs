//! Preallocation from an untrusted length hint.

/// An empty vector with room for the hinted rows, at most 1 MiB of them (serde's cautious bound).
pub fn rows_with_hint<T>(hint: Option<usize>) -> Vec<T> {
    let n = if std::mem::size_of::<T>() == 0 { 0 } else { std::cmp::min(hint.unwrap_or(0), (1024 * 1024) / std::mem::size_of::<T>()) };
    Vec::with_capacity(n)
}
