//! Context of a connection of the consensus network. Another crate than the accept loop's: see README.md. MIT.
use base::{Firewall, Timed};
use parking_lot::Mutex;
use std::mem::ManuallyDrop;
use std::net::Ipv4Addr;
use std::sync::Arc;

/// Three shared handles that are cloned and dropped together.
pub struct Handles { pub a: Arc<[u64; 4]>, pub b: Arc<Vec<u64>>, pub c: Arc<Mutex<Vec<u32>>> }
impl Clone for Handles { fn clone(&self) -> Self { Self { a: self.a.clone(), b: self.b.clone(), c: self.c.clone() } } }
pub struct Named { pub name: String, pub ip: Ipv4Addr, pub stats: Arc<Timed<Firewall>>, pub net: Handles }
/// Returns its argument through a temporary that MIR optimizations keep.
#[inline(always)]
fn moved<T>(value: T) -> T { ManuallyDrop::into_inner(ManuallyDrop::new(value)) }
impl Named {
    pub fn new(ip: Ipv4Addr, stats: Arc<Timed<Firewall>>, net: Handles) -> Self {
        Self { name: moved(format!("consensus msg {ip}")), ip: moved(ip), stats, net }
    }
}
