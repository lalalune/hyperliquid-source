use std::collections::BTreeMap;
use std::net::Ipv4Addr;
pub struct Fw { pub entries: BTreeMap<Ipv4Addr, (String, bool)>, pub nat: Vec<(Ipv4Addr, Ipv4Addr)> }
impl Fw {
    pub fn lookup(&self, ip: Ipv4Addr) -> Option<bool> {
        if let Some(e) = self.entries.get(&ip) { return Some(!e.1); }
        if ip.is_private() { for (a, b) in &self.nat { if *a == ip { return self.entries.get(b).map(|e| !e.1); } } }
        None
    }
}
