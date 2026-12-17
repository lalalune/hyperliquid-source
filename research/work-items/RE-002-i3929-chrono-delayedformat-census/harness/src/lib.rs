#![forbid(unsafe_code)]
//! Probe for chrono 0.4.38 DelayedFormat<StrftimeItems> Display::fmt as
//! instantiated by a node #115 crate (format string recovered at .rodata 0x5eadb2).
//! grow64/grow24 give RawVecInner::reserve multi-layout callers so its element
//! size/align arguments stay un-specialized, as observed in node #115.
pub fn fmt_naive(d: &chrono::NaiveDateTime) -> String { format!("{}", d.format("%Y-%m-%dT%H:%M:%S%.3fZ")) }
pub fn grow64(v: &mut Vec<u64>, n: usize) { v.reserve(n) }
pub fn grow24(v: &mut Vec<[u8; 24]>, n: usize) { v.reserve(n) }
