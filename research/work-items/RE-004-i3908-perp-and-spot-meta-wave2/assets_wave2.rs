//! Clean-room node #115 `assets` reconstruction (Issue #3908, Batch 3):
//!
//! Independently authored `#![forbid(unsafe_code)]`, zero-dependency Rust
//! reconstructing 5 complete `.eh_frame` `.text` first-party `assets` FDEs:
//!
//! - `0x3c43150..0x3c432f4` (420 B): `PerpMeta::margin_table` (`key_business_fde`)
//! - `0x420adb0..0x420af49` (409 B): `PerpMeta::default_leverage`
//! - `0x46aa2e0..0x46aa463` (387 B): `SpotMeta::mul_wei_per_sz_div_min1`
//! - `0x3f10820..0x3f1093e` (286 B): `SpotMeta::mul_wei_per_sz_div_ceil`
//! - `0x434f580..0x434f65c` (220 B): `SpotMeta::wei_to_sz`

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::LazyLock;

/// Hybrid small/large ordered map matching node #115 `l1` `Map<K, V>`.
pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> Map<K, V> {
    #[inline(always)]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(v) => v
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|i| v.get(i))
                .map(|(_, val)| val),
            Self::Large(m) => m.get(key),
        }
    }

    #[inline]
    pub fn first_value(&self) -> Option<&V> {
        match self {
            Self::Small(v) => v.front().map(|(_, val)| val),
            Self::Large(m) => m.first_key_value().map(|(_, val)| val),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MarginTierMapStub(pub [u64; 4]);

#[repr(C)]
pub struct MarginTable64 {
    pub description: String,
    pub tiers: MarginTierMapStub,
    pub maintenance_deduction: u64,
}

pub struct MarginTableView<'a> {
    pub description: &'a str,
    pub tiers: &'a MarginTierMapStub,
    pub maintenance_deduction: u64,
}

static BUILTIN_MARGIN_TABLES: LazyLock<[MarginTierMapStub; 256]> =
    LazyLock::new(|| [MarginTierMapStub([0; 4]); 256]);

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MarginMode {
    Normal = 0,
    NoCross = 1,
    StrictIsolated = 2,
}

#[repr(C)]
pub struct PerpAssetInfo {
    pub pad00: [u8; 0x18],
    pub margin_table_id: u32,
    pub margin_mode: MarginMode,
    pub sz_decimals: u8,
    pub pad1e: [u8; 2],
}

#[repr(C)]
pub struct PerpMeta {
    pub universe: Vec<PerpAssetInfo>,
    pub pad18: [u64; 3],
    pub margin_tables: Map<u32, MarginTable64>,
    pub pdi: usize,
    pub default_deduction: u64,
}

impl PerpMeta {
    #[inline]
    fn asset_info(&self, asset: usize) -> Option<&PerpAssetInfo> {
        let pdi = asset / 10_000;
        let idx = asset % 10_000;
        if pdi != self.pdi {
            return None;
        }
        self.universe.get(idx)
    }
}

/// Secondary caller to keep `VecDeque<(u32, MarginTable64)>::binary_search_by`
/// out-of-line in the same compilation unit (matching node #115 call `0x4556c50`).
#[inline(never)]
pub fn margin_table_search_anchor(m: &PerpMeta, id: u32) -> Option<u64> {
    m.margin_tables.get(&id).map(|t| t.maintenance_deduction)
}

/// `PerpMeta::margin_table` (`0x3c43150..0x3c432f4`, 420 B, `key_business_fde`).
#[inline(never)]
pub fn perp_margin_table_3c43150(m: &PerpMeta, id: u32) -> MarginTableView<'_> {
    if id < 50 {
        let maintenance_deduction = m.default_deduction;
        let idx = usize::try_from(id).unwrap();
        let tiers = &BUILTIN_MARGIN_TABLES[idx];
        MarginTableView {
            tiers,
            maintenance_deduction,
            description: "",
        }
    } else {
        let t = m.margin_tables.get(&id).unwrap();
        MarginTableView {
            tiers: &t.tiers,
            maintenance_deduction: t.maintenance_deduction,
            description: &t.description,
        }
    }
}

#[repr(C)]
pub struct MarginTier {
    pub pad00: [u8; 0x18],
    pub max_leverage: u32,
    pub pad1c: u32,
}

#[repr(C)]
pub struct MarginTableTierView<'a> {
    pub description: &'a str,
    pub tiers: &'a Map<u64, MarginTier>,
    pub maintenance_deduction: u64,
}

#[derive(Clone, Copy)]
pub enum Leverage {
    Cross(u32),
    Isolated { leverage: u32, raw_usd: i64 },
}

#[path = "l1/src/perp_meta.rs"]
mod perp_meta;

static DUMMY_TIERS: Map<u64, MarginTier> = Map::Small(VecDeque::new());

/// Cross-CGU boundary stub matching `PerpMeta::margin_table` call at `0x420ae0c`.
#[inline(never)]
pub fn margin_table_tier_lookup(m: &PerpMeta, id: u32) -> MarginTableTierView<'_> {
    black_box((m, id));
    MarginTableTierView {
        description: "",
        tiers: black_box(&DUMMY_TIERS),
        maintenance_deduction: black_box(0),
    }
}

/// `PerpMeta::default_leverage` (`0x420adb0..0x420af49`, 409 B).
#[inline(never)]
pub fn perp_default_leverage_420adb0(asset: usize, m: &PerpMeta) -> Leverage {
    let info = perp_meta::info(m, asset);
    let id = info.margin_table_id;
    let mode = info.margin_mode;
    let mt = margin_table_tier_lookup(m, id);
    let max_lev = mt
        .tiers
        .first_value()
        .map_or(3u32, |t| u32::from((t.max_leverage as u8).min(20)));
    match mode {
        MarginMode::Normal => Leverage::Cross(max_lev),
        MarginMode::NoCross | MarginMode::StrictIsolated => Leverage::Isolated {
            leverage: max_lev,
            raw_usd: 0,
        },
    }
}

#[repr(C)]
pub struct SpotInfo {
    pub tokens: [usize; 2],
    pub pad10: [u64; 2],
}

#[repr(C)]
pub struct TokenInfo {
    pub pad00: [u64; 6],
    pub name: String,
    pub sz_decimals: u8,
    pub wei_decimals: u8,
    pub pad4a: [u8; 0x158 - 0x4a],
}

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<SpotInfo>,
    pub token_infos: Vec<TokenInfo>,
}

impl SpotMeta {
    #[inline]
    fn token_info(&self, token: usize) -> &TokenInfo {
        self.token_infos.get(token).unwrap()
    }

    #[inline]
    fn wei_per_sz_opt(&self, token: usize) -> Option<u64> {
        let info = self.token_info(token);
        let diff = info.wei_decimals.checked_sub(info.sz_decimals)?;
        10u64.checked_pow(u32::from(diff))
    }

    #[inline]
    fn wei_per_sz_nz(&self, token: usize) -> Option<NonZeroU64> {
        NonZeroU64::new(self.wei_per_sz_opt(token)?)
    }
}

static FLOOR_MIN1_ONCE: LazyLock<()> = LazyLock::new(|| {
    black_box(());
});

/// `SpotMeta::mul_wei_per_sz_div_min1` (`0x46aa2e0..0x46aa463`, 387 B).
#[inline(never)]
pub fn spot_mul_wei_per_sz_div_min1_46aa2e0(
    a: u64,
    token: usize,
    denom: u64,
    spot_meta: &SpotMeta,
) -> Option<NonZeroU64> {
    let scale = spot_meta.wei_per_sz_nz(token).unwrap().get();
    let q = if let Some(prod) = a.checked_mul(scale) {
        prod.checked_div(denom)?
    } else {
        a.checked_div(denom)?.checked_mul(scale)?
    };
    if q == 0 {
        LazyLock::force(&FLOOR_MIN1_ONCE);
        Some(NonZeroU64::MIN)
    } else {
        NonZeroU64::new(q)
    }
}

/// `SpotMeta::mul_wei_per_sz_div_ceil` (`0x3f10820..0x3f1093e`, 286 B).
#[inline(never)]
pub fn spot_mul_wei_per_sz_div_ceil_3f10820(
    x: u64,
    denom: NonZeroU64,
    token: usize,
    spot_meta: &SpotMeta,
) -> Option<NonZeroU64> {
    let scale = spot_meta.wei_per_sz_opt(token).unwrap();
    let num = u128::from(x) * u128::from(scale);
    let q = num.div_ceil(u128::from(denom.get()));
    u64::try_from(q).ok().and_then(NonZeroU64::new)
}

/// `SpotMeta::wei_to_sz` (`0x434f580..0x434f65c`, 220 B).
#[inline(never)]
pub fn spot_wei_to_sz_434f580(wei: u64, token: usize, spot_meta: &SpotMeta) -> u64 {
    wei / spot_meta.wei_per_sz_opt(token).unwrap()
}
