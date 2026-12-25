//! The age check, optimized on its own and inlined at link time. MIT.
use crate::time::*;
fn add(a: u64, b: u64) -> u64 { let (n, o) = a.overflowing_add(b); if o { a.saturating_add(b) } else { n } }
pub fn expired(now: &Time, at: u64, ttl: f64) -> bool { ms(now) >= add(at, dur_ms(ttl)) }
