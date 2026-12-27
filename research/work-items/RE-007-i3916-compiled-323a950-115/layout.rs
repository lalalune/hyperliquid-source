// SPDX-License-Identifier: MIT
// Layout subset of the MIT foundation harness (see README). No serde derives.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
use std::mem::{offset_of, size_of};

enum OracleKind {
    Spot,
    Mark,
    ExternalPerp,
}
enum SpecialRefOracleKey {
    UsdtUsdcPx,
    NativePx,
}
struct Perp(usize);
enum ReferenceOracleKey {
    Special(SpecialRefOracleKey),
    Perp(Perp, OracleKind),
}
enum ReferenceOracleMode {
    Enable,
    Auto,
    Disable,
}

struct ReferenceOracleConfig {
    m: ReferenceOracleMode,
    n: usize,
    r: f64,
    k: bool,
    c: bool,
}

struct ReferenceOracleConfigChange {
    m: Option<ReferenceOracleMode>,
    n: Option<usize>,
    r: Option<f64>,
    k: Option<bool>,
    c: Option<bool>,
}

enum Store<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
struct L1Map<K, V> {
    store: Store<K, V>,
}
struct ReferenceOracleConfigs {
    d: ReferenceOracleConfig,
    kto: L1Map<ReferenceOracleKey, ReferenceOracleConfigChange>,
}

type Configs = ReferenceOracleConfigs;
#[no_mangle]
pub static LAYOUT: [usize; 7] = [
    size_of::<Configs>(),
    size_of::<(ReferenceOracleKey, ReferenceOracleConfigChange)>(),
    offset_of!(Configs, kto),
    offset_of!(Configs, d),
    offset_of!(Configs, d.m),
    offset_of!(Configs, d.k),
    offset_of!(Configs, d.c),
];

#[no_mangle]
fn discard(value: &mut Option<Configs>) {
    *value = None;
}
