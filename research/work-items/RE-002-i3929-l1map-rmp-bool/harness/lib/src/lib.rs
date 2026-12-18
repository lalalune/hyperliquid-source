#![forbid(unsafe_code)]
//! Shared pieces of the node 115 L1Map sequence harness: the recovered container and value builders.

pub mod l1_map;

use l1_map::L1Map;
use serde::{Serialize, Serializer};

/// Builds a value of a given layout from one run-time integer.
pub trait Mk: Sized {
    fn mk(x: u64) -> Self;
}
impl Mk for u8 {
    fn mk(x: u64) -> Self {
        x as u8
    }
}
impl Mk for bool {
    fn mk(x: u64) -> Self {
        x & 1 == 1
    }
}
impl Mk for String {
    fn mk(x: u64) -> Self {
        x.to_string()
    }
}
impl Mk for u64 {
    fn mk(x: u64) -> Self {
        x
    }
}

impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}

pub mod ring_map;

/// In-memory writer with fallible growth.
pub struct FW(pub Vec<u8>);
impl std::io::Write for FW {
    #[inline(always)]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.write_all(buf)?;
        Ok(buf.len())
    }
    #[inline]
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        self.0.try_reserve(buf.len()).map_err(|_| std::io::ErrorKind::OutOfMemory)?;
        self.0.extend_from_slice(buf);
        Ok(())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
