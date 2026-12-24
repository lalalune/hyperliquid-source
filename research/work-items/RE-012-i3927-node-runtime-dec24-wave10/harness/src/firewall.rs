//! Model of the firewall comparison in `node/src/firewall_ips.rs`.
use dep::*;
use std::collections::BTreeSet;
use std::hint::black_box;
use std::net::Ipv4Addr;
pub struct Entry {
    name: String,
    allowed: bool,
}
pub struct Firewall {
    rows: L1Map<Ipv4Addr, Entry>,
}
#[inline]
fn book_of(kind: u8, state: &u64, user: &User) -> Book {
    book(kind, state, &Some(*user))
}
impl Firewall {
    #[inline]
    fn allowed_ips(&self) -> BTreeSet<Ipv4Addr> {
        self.rows.iter().filter(|(_, e)| e.allowed).map(|(ip, _)| *ip).collect()
    }
    #[inline(never)]
    pub fn blocked(&self, ip: Ipv4Addr) -> Option<bool> {
        black_box((self, ip));
        if black_box(false) {
            panic!()
        }
        black_box(None)
    }
    #[inline(never)]
    pub fn check(&self, user: &User, kind: u8, state: &u64, guard: &Guard) {
        if matches!(CONFIG.host, Host::H1 | Host::H2 | Host::H16 | Host::H18) {
            return;
        }
        let allowed: BTreeSet<Ipv4Addr> = self.allowed_ips();
        let abci: BTreeSet<Ipv4Addr> = book_of(kind, state, user).rows.iter().map(|(ip, _)| *ip).collect();
        let mut abci_minus_firewall: BTreeSet<&Ipv4Addr> = abci.difference(&allowed).collect();
        abci_minus_firewall.retain(|ip| self.blocked(**ip) == Some(false));
        let firewall_minus_abci: BTreeSet<&Ipv4Addr> = allowed.difference(&abci).collect();
        if (!abci_minus_firewall.is_empty() || firewall_minus_abci.len() > 6) && guard.guard(&now()) {
            alert(
                &Alert::default(),
                format_args!(
                    "{} @@ [abci_minus_firewall: {:?}] @ [firewall_minus_abci: {:?}]",
                    Text(format_args!("firewall does not match validators")),
                    Limited(&abci_minus_firewall),
                    Limited(&firewall_minus_abci)
                ),
            );
        }
    }
}
