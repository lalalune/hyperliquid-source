//! Peer endpoint as a map key; order of comparison and of hashing as in src/net-utils (0x476f099, 0x47675c0).
use std::hash::{Hash, Hasher};
use std::net::Ipv4Addr;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Direction {
    In,
    Out,
}

#[derive(Clone, Copy, Eq)]
#[repr(transparent)]
pub struct RegistryKey(pub (Ipv4Addr, u16, Direction));

impl PartialEq for RegistryKey {
    fn eq(&self, other: &Self) -> bool {
        let (ip, port, direction) = self.0;
        let (other_ip, other_port, other_direction) = other.0;
        port == other_port && direction == other_direction && ip == other_ip
    }
}

impl Hash for RegistryKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let (ip, port, direction) = &self.0;
        direction.hash(state);
        ip.hash(state);
        port.hash(state);
    }
}

unsafe extern "Rust" {
    /// Start of the report task; opaque here.
    pub fn start_task(compression: bool);
}
