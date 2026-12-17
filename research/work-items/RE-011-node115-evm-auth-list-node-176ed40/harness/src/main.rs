use alloy_eip7702::{Authorization, SignedAuthorization};
use alloy_primitives::{Address, U256};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct AuthorizationWire {
    pub chain_id: U256,
    pub address: Address,
    pub nonce: u64,
    pub y_parity: u8,
    pub r: U256,
    pub s: U256,
}

impl From<SignedAuthorization> for AuthorizationWire {
    fn from(a: SignedAuthorization) -> Self {
        let (y, r, s) = (a.y_parity(), a.r(), a.s());
        let i = a.strip_signature();
        Self { chain_id: i.chain_id, address: i.address, nonce: i.nonce, y_parity: y, r, s }
    }
}

impl From<AuthorizationWire> for SignedAuthorization {
    fn from(a: AuthorizationWire) -> Self {
        SignedAuthorization::new_unchecked(Authorization { chain_id: a.chain_id, address: a.address, nonce: a.nonce }, a.y_parity, a.r, a.s)
    }
}

pub fn auth_list_node(v: Vec<AuthorizationWire>) -> Vec<SignedAuthorization> {
    v.into_iter().map(Into::into).collect()
}

#[inline(never)]
fn user_c(v: Vec<AuthorizationWire>) -> usize { auth_list_node(v).len() }
#[inline(never)]
fn user_d(v: Vec<AuthorizationWire>) -> usize { auth_list_node(v).capacity() }

pub fn auth_list_wire(v: Vec<SignedAuthorization>) -> Vec<AuthorizationWire> {
    v.into_iter().map(Into::into).collect()
}

#[inline(never)]
fn user_a(v: Vec<SignedAuthorization>) -> usize { auth_list_wire(v).len() }
#[inline(never)]
fn user_b(v: Vec<SignedAuthorization>) -> usize { auth_list_wire(v).capacity() }

fn main() {
    let v: Vec<SignedAuthorization> = black_box(Vec::new());
    let w: Vec<SignedAuthorization> = black_box(Vec::new());
    black_box(user_a(v) + user_b(w));
    black_box(user_c(black_box(Vec::new())) + user_d(black_box(Vec::new())));
}
