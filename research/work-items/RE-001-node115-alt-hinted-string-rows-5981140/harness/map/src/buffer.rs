//! Memory for the rows of a map from an untrusted length hint, at most 1 MiB (serde's cautious bound).
use std::mem::MaybeUninit;

/// Returns the memory alone, that is a pointer and a capacity; the length is added by the reader. The node stores the
/// length only after it has loaded the deserializer, so its out-of-line step does not return a whole vector.
pub fn hinted<T>(hint: Option<usize>) -> Box<[MaybeUninit<T>]> {
    let most = if size_of::<T>() == 0 { 0 } else { 1024 * 1024 / size_of::<T>() };
    Box::new_uninit_slice(hint.unwrap_or(0).min(most))
}
