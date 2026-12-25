//! Delayed actions, the market maker vault and exchange settings.
use super::*;
use exch::Spot;
use spot_evm::AlloyB256;
use std::collections::BTreeSet;
use std::num::NonZeroU64;

#[derive(Clone, Copy)] pub enum UtaKind { Technical, Treasury }
#[derive(Clone)] pub struct PublisherVisorVersionReport { pub version: Option<H160>, pub time: Time }
#[derive(Clone)] pub struct ExchangeMisc {
    pub uta: L1Map<User, (usize, UtaKind)>, pub mou: oracle_hip3::OracleUpdates, pub sgd: Option<f64>,
    pub sog: BucketGuard, pub tde: bool, pub tce: bool,
    pub i: Option<(u64, bool)>, pub mtpt: usize, pub pmc: Time,
    pub sre: BTreeSet<User>, pub vpv: L1Map<CValidator, PublisherVisorVersionReport>, pub aci: NonZeroU64,
}

/// Resting order size and price range of one spot pair.
#[derive(Clone)] pub struct Point { pub o: Option<Oid>, pub px: spot_qty::Px }
#[derive(Clone)] pub struct Range { pub order_sz: spot_qty::Sz, pub points: Vec<Point> }
#[derive(Clone)] pub struct Hyperliquidity { pub spot_to_range: L1Map<Spot, Option<Range>>, pub ensure_order_bucket_guard: BucketGuard }
/// Stand-in for the action enum: 226 variants of 240 bytes with an out-of-line clone and drop.
macro_rules! action { ($($v:ident)*) => { pub enum Action { $($v([u64; 29]),)* } } }
macro_rules! variants { ($($a:ident)*) => { action!($($a)*); } }
variants! {V0 V1 V2 V3 V4 V5 V6 V7 V8 V9 V10 V11 V12 V13 V14 V15 V16 V17 V18 V19 V20 V21 V22 V23 V24 V25 V26 V27 V28 V29 V30 V31 V32 V33 V34 V35 V36 V37 V38 V39 V40 V41 V42 V43 V44 V45 V46 V47 V48 V49 V50 V51 V52 V53 V54 V55 V56 V57 V58 V59 V60 V61 V62 V63 V64 V65 V66 V67 V68 V69 V70 V71 V72 V73 V74 V75 V76 V77 V78 V79 V80 V81 V82 V83 V84 V85 V86 V87 V88 V89 V90 V91 V92 V93 V94 V95 V96 V97 V98 V99 V100 V101 V102 V103 V104 V105 V106 V107 V108 V109 V110 V111 V112 V113 V114 V115 V116 V117 V118 V119 V120 V121 V122 V123 V124 V125 V126 V127 V128 V129 V130 V131 V132 V133 V134 V135 V136 V137 V138 V139 V140 V141 V142 V143 V144 V145 V146 V147 V148 V149 V150 V151 V152 V153 V154 V155 V156 V157 V158 V159 V160 V161 V162 V163 V164 V165 V166 V167 V168 V169 V170 V171 V172 V173 V174 V175 V176 V177 V178 V179 V180 V181 V182 V183 V184 V185 V186 V187 V188 V189 V190 V191 V192 V193 V194 V195 V196 V197 V198 V199 V200 V201 V202 V203 V204 V205 V206 V207 V208 V209 V210 V211 V212 V213 V214 V215 V216 V217 V218 V219 V220 V221 V222 V223 V224 V225}
impl Clone for Action { #[inline(never)] fn clone(&self) -> Self { std::hint::black_box(unsafe { std::ptr::read(self) }) } }
impl Drop for Action { #[inline(never)] fn drop(&mut self) { std::hint::black_box(self); } }

/// Where the transaction came from: an EVM block or the broadcaster's address.
#[derive(Clone)] pub enum DelayedActionBroadcaster { Evm(AlloyB256), Broadcaster(User) }
#[derive(Clone)] pub struct DelayedAction {
    pub user: User, pub action: Action, pub id: small::DelayedActionId, pub is_frontend: bool, pub expires_after: Option<u64>, pub broadcaster: DelayedActionBroadcaster,
}
#[derive(Clone)] pub struct ActionDelayer {
    pub delayed_actions: L1Map<Time, Vec<DelayedAction>>, pub user_to_n_delayed_actions: L1Map<User, usize>, pub ldb: L1Map<User, Time>,
    pub n_total_delayed_actions: usize, pub max_n_delayed_actions: usize, pub delay_scale: f64,
}
