//! Selected byte-oriented startup path join, composed with prior admission.
use node115_startup_admission::{Entry, Metadata, View, admit_listing};
use std::ffi::CStr;

/// One enumeration result. `Name` excludes its terminating NUL when joined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameEntry<'a> {
    Failed,
    Name(&'a CStr),
}

/// Successful byte join with the #115 base-copy and growth order.
/// Allocation failures and filesystem access are outside this model.
pub fn join_path_bytes(base: &[u8], child: &[u8]) -> Vec<u8> {
    let mut out = base.to_vec();
    if child.starts_with(b"/") {
        // #115 resets only the length. The copied base capacity remains available.
        out.clear();
    } else if !out.is_empty() && out.last() != Some(&b'/') {
        out.push(b'/');
    }
    out.extend_from_slice(child);
    out
}

/// Join each successful native name, query supplied metadata on those exact
/// bytes, then pass the joined result to the existing UTF-8/view admission.
/// The crate performs no filesystem access; `metadata` is supplied by the caller.
/// A failed entry or outer error invokes no callback.
pub fn admit_named_listing<E, F>(
    view: View,
    base: &[u8],
    listing: Result<&[NameEntry<'_>], E>,
    metadata: &mut F,
) -> Result<Vec<String>, E>
where
    F: FnMut(&[u8]) -> Metadata,
{
    let entries = listing?;
    let mut joined = Vec::new();
    for entry in entries {
        if let NameEntry::Name(name) = entry {
            let bytes = join_path_bytes(base, name.to_bytes());
            let result = metadata(&bytes);
            joined.push((bytes, result));
        }
    }
    let mapped: Vec<_> = joined
        .iter()
        .map(|(bytes, metadata)| Entry::Path {
            joined_path_bytes: bytes,
            metadata: *metadata,
        })
        .collect();
    admit_listing(view, Ok::<_, E>(&mapped))
}
