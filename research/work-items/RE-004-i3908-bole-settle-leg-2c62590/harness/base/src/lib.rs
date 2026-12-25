#![allow(dead_code)]
pub mod l1_map;
use l1_map::L1Map;

#[derive(Clone, Copy, Default)]
pub struct Time { pub date: i32, pub secs: u32, pub frac: u32 }

#[derive(Clone, Copy)]
pub struct Side { pub total: u64, pub cap: u64, pub user_cap: u64, pub index: u64 }

#[derive(Clone, Copy)]
pub struct Reserve {
    pub ltv: Option<u64>, pub price: u64, pub cash: u64, pub fee: u64, pub pending: u64,
    pub w30: u64, pub w38: u64, pub sides: [Side; 2], pub curve: [u64; 4], pub updated: [u64; 2],
}

#[derive(Clone, Copy, Default)]
pub struct Leg { pub carried: u64, pub shares: u64 }

#[derive(Clone, Copy, Default)]
pub struct Position { pub legs: [Leg; 2] }

#[derive(Clone)]
pub struct UserBole { pub positions: L1Map<u64, Position>, pub extra: [u64; 3] }
