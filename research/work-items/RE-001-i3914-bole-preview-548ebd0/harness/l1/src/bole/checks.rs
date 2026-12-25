//! Interfaces of the callees; bodies are stand-ins.
use super::reserve::{Reserve, Reserves};
use super::user_state::{Failure, UserBole};
use std::hint::black_box;
use std::panic::Location;
pub enum E {
    A,
    B,
    C,
}
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum D {
    D0,
    D1,
    D2,
    D3,
    D4,
    D5,
    D6,
    D7,
    D8,
    D9,
    D10,
    D11,
    D12,
    D13,
    D14,
    D15,
    D16,
}
#[repr(C)]
pub struct Health {
    pub used: u64,
    pub x: u64,
    pub t1: u64,
    pub t2: u64,
    pub t3: u64,
}
#[inline(never)]
#[track_caller]
pub fn equity(r: &Reserve) -> Result<u64, E> {
    black_box((r, Location::caller()));
    black_box(Err(E::B))
}
#[inline(never)]
pub fn utilization(r: &Reserve) -> Result<u64, E> {
    black_box(r);
    black_box(Err(E::A))
}
#[inline(never)]
pub(crate) fn health(
    u: &UserBole,
    r: &Reserves,
    limit: u64,
    token: Option<u64>,
) -> Result<Health, E> {
    black_box((u, r, limit, token));
    black_box(Err(E::C))
}
#[inline(never)]
pub fn min_leg(
    u: &UserBole,
    token: u64,
    borrow: bool,
    r: &Reserve,
    limit: u64,
) -> Result<(), Failure> {
    black_box((u, token, borrow, r, limit));
    black_box(Err(Failure::Math))
}
#[inline(never)]
pub fn direction(
    a: &UserBole,
    b: &UserBole,
    eq: u64,
    token: u64,
    borrow: bool,
    reduce: bool,
    r: &Reserve,
) -> Result<(), D> {
    black_box((a, b, eq, token, borrow, reduce, r));
    black_box(Err(D::D0))
}
