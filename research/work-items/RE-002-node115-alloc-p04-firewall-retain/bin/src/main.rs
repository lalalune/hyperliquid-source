use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use firewall_up::Fw;
fn main() {
    let fw = Fw { entries: Default::default(), nat: vec![] };
    let a: BTreeSet<Ipv4Addr> = std::hint::black_box(BTreeSet::new());
    let b: BTreeSet<Ipv4Addr> = std::hint::black_box(BTreeSet::new());
    let fw = std::hint::black_box(&fw);
    let mut d: BTreeSet<&Ipv4Addr> = a.difference(&b).collect();
    d.retain(|ip| fw.lookup(**ip) == Some(false));
    println!("{}", d.len());
}
