// SPDX-License-Identifier: MIT
//! Input prefix and owned response for the annotation projection on #115.
use std::mem::{offset_of, size_of};
pub struct Contents(pub String, pub Option<String>, pub Vec<String>);
#[repr(C)]
pub struct Source {
    first: String,
    unknown: [u64; 3],
    items: Vec<String>,
    second: Option<String>,
}
#[inline(never)]
pub fn copy_note(a: &Source) -> Contents {
    Contents(a.first.clone(), a.second.clone(), a.items.clone())
}
const _: () = {
    assert!(size_of::<Source>() == 96);
    assert!(offset_of!(Source, items) == 0x30);
    assert!(offset_of!(Source, second) == 0x48);
    assert!(size_of::<Contents>() == 72);
    assert!(offset_of!(Contents, 1) == 0x30);
    assert!(offset_of!(Contents, 2) == 0x18);
};
