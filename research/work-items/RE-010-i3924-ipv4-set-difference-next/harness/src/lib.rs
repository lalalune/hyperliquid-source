//! RE-010 #3924 (MIT). Vehicle for the std monomorph
//! <alloc::collections::btree::set::Difference<Ipv4Addr> as Iterator>::next (node #115 0x5344140).
//! The node's only caller is Vec<&Ipv4Addr>::from_iter(Difference) at 0x5b94720, which calls next twice;
//! this vehicle collects a set difference into a Vec of references in the same way.
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

#[no_mangle]
#[inline(never)]
pub fn ipv4_set_difference<'a>(a: &'a BTreeSet<Ipv4Addr>, b: &'a BTreeSet<Ipv4Addr>) -> Vec<&'a Ipv4Addr> {
    a.difference(b).collect()
}
