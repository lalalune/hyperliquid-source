use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use l1::{Address, Book};

pub const CONFIGURATION_ERROR: &str = "CONFIGURATION ERROR";

pub enum HomeUser {
    User(Address),
    Unset,
}

#[repr(C)]
pub struct State {
    pub head: [u64; 0x31e],
    pub cell: std::sync::atomic::AtomicU64,
    pub book: Book,
    pub validators: BTreeSet<Address>,
    pub disabled: BTreeSet<Ipv4Addr>,
}

pub fn check_home_node(ip: &Ipv4Addr, home: &HomeUser, state: &State) {
    if state.disabled.contains(ip) {
        panic!("{CONFIGURATION_ERROR} Home node is disabled: {}", *ip);
    }
    let HomeUser::User(home) = *home else { return };
    if state.validators.iter().copied().any(|v| matches!(l1::resolve(&state.book, &v), Ok(u) if u == home)) {
        panic!("{CONFIGURATION_ERROR} Home node is disabled: {home}");
    }
}


#[inline(never)]
pub fn resolves_any(state: &State, a: &Address, b: &Address) -> bool {
    let x = match l1::resolve(&state.book, a) {
        Ok(_) => true,
        Err(e) => {
            drop(e);
            false
        }
    };
    x && match l1::resolve(&state.book, b) {
        Ok(_) => true,
        Err(e) => {
            drop(e);
            false
        }
    }
}

#[inline(never)]
pub fn node_filler(mut x: u64) -> u64 {
    x10! { x10! { x10! { x = std::hint::black_box(x.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(9)); } } }
    x
}
