// SPDX-License-Identifier: MIT
//! Node #115 serde field visitors, second set: each maps a map key to a field index. Keys, aliases and arm order
//! were recovered from the target functions. Two layouts occur besides packet one: one arm per alias, and arms ordered by key
//! length. Private visitors are reached through a reader that passes a u32 length, as the target callers do.
#![allow(dead_code, clippy::all)]

/// rmp_serde decode error: nine variants, so the Ok niche is tag 9.
pub enum RmpErr { V0([u8; 24]), V1(u8), V2, V3, V4, V5, V6, V7, V8 }
/// serde_json error: a boxed value, Ok is tag 0.
pub struct JsonErr(pub [u64; 3]);

/// `HashSignatureTracker`
pub mod hash_signature_tracker {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        Tracker = 0,
        Qrs = 1,
        HighestQuorumHeight = 2,
        Htm = 3,
        Adu = 4,
        H = 5,
        Ignore = 6,
    }
    #[inline(never)]
    fn visit_bytes_rmp(_v: (), key: &[u8]) -> Result<Field, RmpErr> {
        match key {
            b"tracker" => Ok(Field::Tracker),
            b"qrs" | b"quorum_l1_hashes" => Ok(Field::Qrs),
            b"highest_quorum_height" => Ok(Field::HighestQuorumHeight),
            b"htm" => Ok(Field::Htm),
            b"adu" => Ok(Field::Adu),
            b"h" => Ok(Field::H),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn read_bytes_rmp(b: &[u8], n: u32) -> Result<Field, RmpErr> {
        if n as usize > b.len() { return Err(RmpErr::V2); }
        visit_bytes_rmp((), &b[..n as usize])
    }
}

/// `DelayedAction`
pub mod delayed_action {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        User = 0,
        Action = 1,
        Id = 2,
        IsFrontend = 3,
        ExpiresAfter = 4,
        Broadcaster = 5,
        Ignore = 6,
    }
    #[inline(never)]
    fn visit_bytes_rmp(_v: (), key: &[u8]) -> Result<Field, RmpErr> {
        match key {
            b"user" => Ok(Field::User),
            b"action" => Ok(Field::Action),
            b"id" => Ok(Field::Id),
            b"is_frontend" => Ok(Field::IsFrontend),
            b"expires_after" => Ok(Field::ExpiresAfter),
            b"broadcaster" => Ok(Field::Broadcaster),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn read_bytes_rmp(b: &[u8], n: u32) -> Result<Field, RmpErr> {
        if n as usize > b.len() { return Err(RmpErr::V2); }
        visit_bytes_rmp((), &b[..n as usize])
    }
}

/// `Oracle`
pub mod oracle {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        Pxs2 = 0,
        ErrDurGuard = 1,
        R = 2,
        Msoe = 3,
        Lmpe = 4,
        Psro = 5,
        Pmpo = 6,
        Pmep = 7,
        Mpcg = 8,
        Ignore = 9,
    }
    #[inline(never)]
    fn visit_bytes_rmp(_v: (), key: &[u8]) -> Result<Field, RmpErr> {
        match key {
            b"pxs2" => Ok(Field::Pxs2),
            b"err_dur_guard" => Ok(Field::ErrDurGuard),
            b"r" | b"ror" => Ok(Field::R),
            b"msoe" => Ok(Field::Msoe),
            b"lmpe" => Ok(Field::Lmpe),
            b"psro" => Ok(Field::Psro),
            b"pmpo" => Ok(Field::Pmpo),
            b"pmep" => Ok(Field::Pmep),
            b"mpcg" => Ok(Field::Mpcg),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn read_bytes_rmp(b: &[u8], n: u32) -> Result<Field, RmpErr> {
        if n as usize > b.len() { return Err(RmpErr::V2); }
        visit_bytes_rmp((), &b[..n as usize])
    }
}

/// `Hip3BackstopLiquidatorParams`
pub mod hip3_backstop_liquidator_params {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        M = 0,
        HalfLife = 1,
        MaxSlippage = 2,
        MaxNDepositors = 3,
        Ignore = 4,
    }
    #[inline(never)]
    fn visit_bytes_rmp(_v: (), key: &[u8]) -> Result<Field, RmpErr> {
        match key {
            b"m" => Ok(Field::M),
            b"half_life" => Ok(Field::HalfLife),
            b"max_slippage" => Ok(Field::MaxSlippage),
            b"max_n_depositors" => Ok(Field::MaxNDepositors),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn read_bytes_rmp(b: &[u8], n: u32) -> Result<Field, RmpErr> {
        if n as usize > b.len() { return Err(RmpErr::V2); }
        visit_bytes_rmp((), &b[..n as usize])
    }
}

/// `Hyperliquidity`
pub mod hyperliquidity {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        SpotToRange = 0,
        EnsureOrderBucketGuard = 1,
        Ignore = 2,
    }
    #[inline(never)]
    fn visit_bytes_rmp(_v: (), key: &[u8]) -> Result<Field, RmpErr> {
        match key {
            b"spot_to_range" => Ok(Field::SpotToRange),
            b"ensure_order_bucket_guard" => Ok(Field::EnsureOrderBucketGuard),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn read_bytes_rmp(b: &[u8], n: u32) -> Result<Field, RmpErr> {
        if n as usize > b.len() { return Err(RmpErr::V2); }
        visit_bytes_rmp((), &b[..n as usize])
    }
}

/// `MultiSigVecData`
pub mod multi_sig_vec_data {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        SignatureChainId = 0,
        MultiSigUser = 1,
        Signatures = 2,
        OuterSigner = 3,
        InnerCustomVec = 4,
        Ignore = 5,
    }
    #[inline(never)]
    fn visit_bytes_rmp(_v: (), key: &[u8]) -> Result<Field, RmpErr> {
        match key {
            b"signature_chain_id" => Ok(Field::SignatureChainId),
            b"multi_sig_user" => Ok(Field::MultiSigUser),
            b"signatures" => Ok(Field::Signatures),
            b"outer_signer" => Ok(Field::OuterSigner),
            b"inner_custom_vec" => Ok(Field::InnerCustomVec),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn read_bytes_rmp(b: &[u8], n: u32) -> Result<Field, RmpErr> {
        if n as usize > b.len() { return Err(RmpErr::V2); }
        visit_bytes_rmp((), &b[..n as usize])
    }
}

/// `BugAlertAck`
pub mod bug_alert_ack {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        CodeLocation = 0,
        LastSeenBefore = 1,
        Ignore = 2,
    }
    #[inline(never)]
    fn visit_bytes_rmp(_v: (), key: &[u8]) -> Result<Field, RmpErr> {
        match key {
            b"code_location" => Ok(Field::CodeLocation),
            b"last_seen_before" => Ok(Field::LastSeenBefore),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn read_bytes_rmp(b: &[u8], n: u32) -> Result<Field, RmpErr> {
        if n as usize > b.len() { return Err(RmpErr::V2); }
        visit_bytes_rmp((), &b[..n as usize])
    }
}

/// `Ignore`
pub mod ignore {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        Until = 0,
        RequiredMatches = 1,
        Ignore = 2,
    }
    #[inline(never)]
    fn visit_bytes_rmp(_v: (), key: &[u8]) -> Result<Field, RmpErr> {
        match key {
            b"until" => Ok(Field::Until),
            b"required_matches" => Ok(Field::RequiredMatches),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn read_bytes_rmp(b: &[u8], n: u32) -> Result<Field, RmpErr> {
        if n as usize > b.len() { return Err(RmpErr::V2); }
        visit_bytes_rmp((), &b[..n as usize])
    }
}

/// `Locus`
pub mod locus {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        Ctx = 0,
        Cls = 1,
        Scl = 2,
        Ftr = 3,
        Ust = 4,
        Chn = 5,
        Pdl = 6,
        UaR = 7,
        Blp = 8,
        Qus = 9,
        Ctr = 10,
        Uac = 11,
        Vlt = 12,
        Hcm = 13,
        Pmu = 14,
        Msc = 15,
        Ignore = 16,
    }
    #[inline(never)]
    fn visit_bytes_rmp(_v: (), key: &[u8]) -> Result<Field, RmpErr> {
        match key {
            b"ctx" => Ok(Field::Ctx),
            b"cls" => Ok(Field::Cls),
            b"scl" => Ok(Field::Scl),
            b"ftr" => Ok(Field::Ftr),
            b"ust" => Ok(Field::Ust),
            b"chn" => Ok(Field::Chn),
            b"pdl" => Ok(Field::Pdl),
            b"uaR" => Ok(Field::UaR),
            b"blp" => Ok(Field::Blp),
            b"qus" => Ok(Field::Qus),
            b"ctr" => Ok(Field::Ctr),
            b"uac" => Ok(Field::Uac),
            b"vlt" => Ok(Field::Vlt),
            b"hcm" => Ok(Field::Hcm),
            b"pmu" => Ok(Field::Pmu),
            b"msc" => Ok(Field::Msc),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn read_bytes_rmp(b: &[u8], n: u32) -> Result<Field, RmpErr> {
        if n as usize > b.len() { return Err(RmpErr::V2); }
        visit_bytes_rmp((), &b[..n as usize])
    }
}

/// `ExchangeMisc`
pub mod exchange_misc {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        Uta = 0,
        Mou = 1,
        Sgd = 2,
        Sog = 3,
        Tde = 4,
        Tce = 5,
        I = 6,
        Mtpt = 7,
        Pmc = 8,
        Sre = 9,
        Vpv = 10,
        Aci = 11,
        Ignore = 12,
    }
    #[inline(never)]
    fn visit_bytes_rmp(_v: (), key: &[u8]) -> Result<Field, RmpErr> {
        match key {
            b"uta" => Ok(Field::Uta),
            b"mou" => Ok(Field::Mou),
            b"sgd" => Ok(Field::Sgd),
            b"sog" => Ok(Field::Sog),
            b"tde" => Ok(Field::Tde),
            b"tce" => Ok(Field::Tce),
            b"i" => Ok(Field::I),
            b"mtpt" => Ok(Field::Mtpt),
            b"pmc" => Ok(Field::Pmc),
            b"sre" => Ok(Field::Sre),
            b"vpv" => Ok(Field::Vpv),
            b"aci" => Ok(Field::Aci),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn read_bytes_rmp(b: &[u8], n: u32) -> Result<Field, RmpErr> {
        if n as usize > b.len() { return Err(RmpErr::V2); }
        visit_bytes_rmp((), &b[..n as usize])
    }
}

/// `BolePool`
pub mod bole_pool {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        Dp = 0,
        Du = 1,
        O = 2,
        Os = 3,
        Pmmt = 4,
        Pmmu = 5,
        E = 6,
        Pmv = 7,
        Pma = 8,
        R = 9,
        P = 10,
        Enp = 11,
        B = 12,
        Bog = 13,
        Pmdl = 14,
        Pml = 15,
        Uobc = 16,
        Ubgl = 17,
        Ubul = 18,
        Bwo = 19,
        Mbs = 20,
        U = 21,
        Ignore = 22,
    }
    #[inline(never)]
    pub fn visit_bytes_rmp(_v: (), key: &[u8]) -> Result<Field, RmpErr> {
        match key {
            b"dp" => Ok(Field::Dp),
            b"du" => Ok(Field::Du),
            b"o" => Ok(Field::O),
            b"os" => Ok(Field::Os),
            b"pmmt" => Ok(Field::Pmmt),
            b"pmmu" => Ok(Field::Pmmu),
            b"e" => Ok(Field::E),
            b"enabled" => Ok(Field::E),
            b"pmv" => Ok(Field::Pmv),
            b"pma" => Ok(Field::Pma),
            b"r" => Ok(Field::R),
            b"reserves" => Ok(Field::R),
            b"p" => Ok(Field::P),
            b"usdt_usdc_px" => Ok(Field::P),
            b"enp" => Ok(Field::Enp),
            b"n" => Ok(Field::Enp),
            b"b" => Ok(Field::B),
            b"bl" => Ok(Field::B),
            b"bog" => Ok(Field::Bog),
            b"pmdl" => Ok(Field::Pmdl),
            b"pml" => Ok(Field::Pml),
            b"uobc" => Ok(Field::Uobc),
            b"ubgl" => Ok(Field::Ubgl),
            b"ubul" => Ok(Field::Ubul),
            b"bwo" => Ok(Field::Bwo),
            b"mbs" => Ok(Field::Mbs),
            b"u" => Ok(Field::U),
            b"user_to_state" => Ok(Field::U),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn visit_str_rmp(_v: (), key: &str) -> Result<Field, RmpErr> {
        match key {
            "o" => Ok(Field::O),
            "e" => Ok(Field::E),
            "r" => Ok(Field::R),
            "p" => Ok(Field::P),
            "n" => Ok(Field::Enp),
            "b" => Ok(Field::B),
            "u" => Ok(Field::U),
            "dp" => Ok(Field::Dp),
            "du" => Ok(Field::Du),
            "os" => Ok(Field::Os),
            "bl" => Ok(Field::B),
            "pmv" => Ok(Field::Pmv),
            "pma" => Ok(Field::Pma),
            "enp" => Ok(Field::Enp),
            "bog" => Ok(Field::Bog),
            "pml" => Ok(Field::Pml),
            "bwo" => Ok(Field::Bwo),
            "mbs" => Ok(Field::Mbs),
            "pmmt" => Ok(Field::Pmmt),
            "pmmu" => Ok(Field::Pmmu),
            "pmdl" => Ok(Field::Pmdl),
            "uobc" => Ok(Field::Uobc),
            "ubgl" => Ok(Field::Ubgl),
            "ubul" => Ok(Field::Ubul),
            "enabled" => Ok(Field::E),
            "reserves" => Ok(Field::R),
            "usdt_usdc_px" => Ok(Field::P),
            "user_to_state" => Ok(Field::U),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn visit_str_json(_v: (), key: &str) -> Result<Field, JsonErr> {
        match key {
            "o" => Ok(Field::O),
            "e" => Ok(Field::E),
            "r" => Ok(Field::R),
            "p" => Ok(Field::P),
            "n" => Ok(Field::Enp),
            "b" => Ok(Field::B),
            "u" => Ok(Field::U),
            "dp" => Ok(Field::Dp),
            "du" => Ok(Field::Du),
            "os" => Ok(Field::Os),
            "bl" => Ok(Field::B),
            "pmv" => Ok(Field::Pmv),
            "pma" => Ok(Field::Pma),
            "enp" => Ok(Field::Enp),
            "bog" => Ok(Field::Bog),
            "pml" => Ok(Field::Pml),
            "bwo" => Ok(Field::Bwo),
            "mbs" => Ok(Field::Mbs),
            "pmmt" => Ok(Field::Pmmt),
            "pmmu" => Ok(Field::Pmmu),
            "pmdl" => Ok(Field::Pmdl),
            "uobc" => Ok(Field::Uobc),
            "ubgl" => Ok(Field::Ubgl),
            "ubul" => Ok(Field::Ubul),
            "enabled" => Ok(Field::E),
            "reserves" => Ok(Field::R),
            "usdt_usdc_px" => Ok(Field::P),
            "user_to_state" => Ok(Field::U),
            _ => Ok(Field::Ignore),
        }
    }
}
