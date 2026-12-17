// SPDX-License-Identifier: MIT
//! Node #115 serde field visitors, third set: each maps a map key to a field index. Keys, aliases and arm order
//! were recovered from the target functions. Two layouts occur besides packet one: one arm per alias, and arms ordered by key
//! length. Private visitors are reached through a reader that passes a u32 length, as the target callers do.
#![allow(dead_code, clippy::all)]

/// rmp_serde decode error: nine variants, so the Ok niche is tag 9.
pub enum RmpErr { V0([u8; 24]), V1(u8), V2, V3, V4, V5, V6, V7, V8 }
/// serde_json error: a boxed value, Ok is tag 0.
pub struct JsonErr(pub [u64; 3]);

/// `HashHardQuorum`
pub mod hash_hard_quorum {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        H = 0,
        A = 1,
        B = 2,
        Ignore = 3,
    }
    #[inline(never)]
    fn visit_bytes_rmp(_v: (), key: &[u8]) -> Result<Field, RmpErr> {
        match key {
            b"h" => Ok(Field::H),
            b"l1_hash" => Ok(Field::H),
            b"a" => Ok(Field::A),
            b"hot_user_to_signature" => Ok(Field::A),
            b"b" => Ok(Field::B),
            b"hard_voter_to_signature" => Ok(Field::B),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn read_bytes_rmp(b: &[u8], n: u32) -> Result<Field, RmpErr> {
        if n as usize > b.len() { return Err(RmpErr::V2); }
        visit_bytes_rmp((), &b[..n as usize])
    }
    #[inline(never)]
    fn visit_str_rmp(_v: (), key: &str) -> Result<Field, RmpErr> {
        match key {
            "h" => Ok(Field::H),
            "a" => Ok(Field::A),
            "b" => Ok(Field::B),
            "l1_hash" => Ok(Field::H),
            "hot_user_to_signature" => Ok(Field::A),
            "hard_voter_to_signature" => Ok(Field::B),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn read_str_rmp(b: &[u8], n: usize) -> Result<Field, RmpErr> {
        if n > b.len() { return Err(RmpErr::V2); }
        visit_str_rmp((), match core::str::from_utf8(&b[..n]) { Ok(s) => s, Err(_) => return Err(RmpErr::V2) })
    }
}

/// `Trigger`
pub mod trigger {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        IsMarket = 0,
        P = 1,
        T = 2,
        Ignore = 3,
    }
    #[inline(never)]
    fn visit_bytes_rmp(_v: (), key: &[u8]) -> Result<Field, RmpErr> {
        match key {
            b"isMarket" => Ok(Field::IsMarket),
            b"m" => Ok(Field::IsMarket),
            b"p" => Ok(Field::P),
            b"triggerPx" => Ok(Field::P),
            b"t" => Ok(Field::T),
            b"tpsl" => Ok(Field::T),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn read_bytes_rmp(b: &[u8], n: u32) -> Result<Field, RmpErr> {
        if n as usize > b.len() { return Err(RmpErr::V2); }
        visit_bytes_rmp((), &b[..n as usize])
    }
}

/// `SpotDeployAction::UserGenesis`
pub mod user_genesis {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        Token = 0,
        UserAndWei = 1,
        ExistingTokenAndWei = 2,
        BlacklistUsers = 3,
        Ignore = 4,
    }
    #[inline(never)]
    fn visit_bytes_json(_v: (), key: &[u8]) -> Result<Field, JsonErr> {
        match key {
            b"token" => Ok(Field::Token),
            b"userAndWei" => Ok(Field::UserAndWei),
            b"existingTokenAndWei" => Ok(Field::ExistingTokenAndWei),
            b"blacklistUsers" => Ok(Field::BlacklistUsers),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn read_bytes_json(b: &[u8], n: usize) -> Result<Field, JsonErr> {
        if n > b.len() { return Err(JsonErr([0; 3])); }
        visit_bytes_json((), &b[..n])
    }
}

/// `SpotDeployAction::RegisterHyperliquidity`
pub mod register_hyperliquidity {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        Spot = 0,
        StartPx = 1,
        OrderSz = 2,
        NOrders = 3,
        NSeededLevels = 4,
        Ignore = 5,
    }
    #[inline(never)]
    fn visit_bytes_json(_v: (), key: &[u8]) -> Result<Field, JsonErr> {
        match key {
            b"spot" => Ok(Field::Spot),
            b"startPx" => Ok(Field::StartPx),
            b"orderSz" => Ok(Field::OrderSz),
            b"nOrders" => Ok(Field::NOrders),
            b"nSeededLevels" => Ok(Field::NSeededLevels),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn read_bytes_json(b: &[u8], n: usize) -> Result<Field, JsonErr> {
        if n > b.len() { return Err(JsonErr([0; 3])); }
        visit_bytes_json((), &b[..n])
    }
}

/// `UserOutcomeAction::NegateOutcome`
pub mod negate_outcome {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        Question = 0,
        Outcome = 1,
        Amount = 2,
        Ignore = 3,
    }
    #[inline(never)]
    fn visit_bytes_json(_v: (), key: &[u8]) -> Result<Field, JsonErr> {
        match key {
            b"question" => Ok(Field::Question),
            b"outcome" => Ok(Field::Outcome),
            b"amount" => Ok(Field::Amount),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn read_bytes_json(b: &[u8], n: usize) -> Result<Field, JsonErr> {
        if n > b.len() { return Err(JsonErr([0; 3])); }
        visit_bytes_json((), &b[..n])
    }
}
