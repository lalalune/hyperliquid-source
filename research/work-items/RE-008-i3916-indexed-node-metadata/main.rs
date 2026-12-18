//! Clean-room model of a node 115 artifact record that accepts only NodeMetadata content (MIT).
//! The record types come from the RE-008 artifacts harness; the type name below is a stand-in.
use node_artifacts::{IndexedArtifactContentSerde, IndexedArtifactSerde, NodeMetadata};
use serde::de::{DeserializeOwned, Error};
use serde::{Deserialize, Deserializer};

/// An indexed artifact whose content must be NodeMetadata.
pub struct IndexedNodeMetadata { pub hyperliquid_index: u64, pub m: NodeMetadata }

impl<'de> Deserialize<'de> for IndexedNodeMetadata {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let IndexedArtifactSerde { hyperliquid_index, c } = IndexedArtifactSerde::deserialize(d)?;
        match c {
            IndexedArtifactContentSerde::NodeMetadata(m) => Ok(Self { hyperliquid_index, m }),
            _ => Err(D::Error::custom("invalid content")),
        }
    }
}

#[inline(never)]
fn use_it<T: DeserializeOwned>(v: &serde_json::Value) -> bool {
    std::hint::black_box(serde_json::from_value::<T>(v.clone()).ok()).is_some()
}

pub fn exercise(b: &[u8]) -> usize {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(b) else { return 0 };
    use_it::<IndexedNodeMetadata>(&v) as usize + use_it::<Vec<IndexedNodeMetadata>>(&v) as usize
        + use_it::<Option<IndexedNodeMetadata>>(&v) as usize
        + use_it::<IndexedArtifactSerde>(&v) as usize
}

use std::alloc::{GlobalAlloc, Layout};
use std::ffi::{c_int, c_void};

const ALIGNOF_MAX_ALIGN_T: usize = 16;
const MALLOCX_ZERO: c_int = 0x40;

extern "C" {
    #[link_name = "_rjem_malloc"]
    fn je_malloc(size: usize) -> *mut c_void;
    #[link_name = "_rjem_calloc"]
    fn je_calloc(number: usize, size: usize) -> *mut c_void;
    #[link_name = "_rjem_mallocx"]
    fn je_mallocx(size: usize, flags: c_int) -> *mut c_void;
    #[link_name = "_rjem_rallocx"]
    fn je_rallocx(ptr: *mut c_void, size: usize, flags: c_int) -> *mut c_void;
    #[link_name = "_rjem_realloc"]
    fn je_realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
    #[link_name = "_rjem_sdallocx"]
    fn je_sdallocx(ptr: *mut c_void, size: usize, flags: c_int);
}

#[inline]
fn layout_to_flags(align: usize, size: usize) -> c_int {
    if align <= ALIGNOF_MAX_ALIGN_T && align <= size {
        0
    } else {
        align.trailing_zeros() as c_int
    }
}

macro_rules! assume {
    ($e:expr) => {
        if !($e) {
            core::hint::unreachable_unchecked();
        }
    };
}

struct Jemalloc;

unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        assume!(layout.size() != 0);
        let flags = layout_to_flags(layout.align(), layout.size());
        let ptr = if flags == 0 {
            je_malloc(layout.size())
        } else {
            je_mallocx(layout.size(), flags)
        };
        ptr as *mut u8
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        assume!(layout.size() != 0);
        let flags = layout_to_flags(layout.align(), layout.size());
        let ptr = if flags == 0 {
            je_calloc(1, layout.size())
        } else {
            je_mallocx(layout.size(), flags | MALLOCX_ZERO)
        };
        ptr as *mut u8
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        assume!(!ptr.is_null());
        assume!(layout.size() != 0);
        let flags = layout_to_flags(layout.align(), layout.size());
        je_sdallocx(ptr as *mut c_void, layout.size(), flags)
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        assume!(layout.size() != 0);
        assume!(new_size != 0);
        let flags = layout_to_flags(layout.align(), new_size);
        let ptr = if flags == 0 {
            je_realloc(ptr as *mut c_void, new_size)
        } else {
            je_rallocx(ptr as *mut c_void, new_size, flags)
        };
        ptr as *mut u8
    }
}

#[cfg(not(test))]
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;


fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() > 1 { std::process::exit(exercise(a[1].as_bytes()) as i32); }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(c: &str) -> Result<IndexedNodeMetadata, serde_json::Error> {
        let h = "11".repeat(32);
        let text = format!(r#"{{"hyperliquid_index": 5, "c": {}}}"#, c.replace("HASH", &h));
        serde_json::from_value(serde_json::from_str(&text).unwrap())
    }

    #[test]
    fn node_metadata_content_is_accepted() {
        let r = read(r#"{"NodeMetadata": {"hv": 7, "bh": "0xHASH"}}"#).expect("accepted");
        assert_eq!((r.hyperliquid_index, r.m.hv, r.m.bh.0[31]), (5, 7, 0x11));
    }

    #[test]
    fn other_content_is_invalid() {
        let e = read(r#"{"VisorMetadata": {"h": "0xHASH"}}"#).err().expect("rejected");
        assert_eq!(e.to_string(), "invalid content");
        assert!(read(r#"{"NodeMetadata": {"hv": 7}}"#).is_err());
    }
}
