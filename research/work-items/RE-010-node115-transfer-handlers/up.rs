//! Keep the ordered key type and its stable sort in a separate crate.
//! This preserves the indirect driftsort_main call at 0x451e980.
#![forbid(unsafe_code)]
use std::collections::BTreeSet;
include!("types.rs");

#[inline(never)]
pub fn sort(keys: &mut [AdmissionKey]) {
    keys.sort()
}
