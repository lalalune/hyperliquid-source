//! Upstream crate of the harness: it instantiates the stable sort of `usize`, which the collector then reaches through the GOT.
#[inline(never)]
pub fn upstream_sort(v: &mut Vec<usize>) { v.sort() }
