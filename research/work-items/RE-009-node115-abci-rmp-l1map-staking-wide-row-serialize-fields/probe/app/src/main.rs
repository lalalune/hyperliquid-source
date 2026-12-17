use serde::{Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct V(u64);
impl Serialize for V {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(black_box(self.0))
    }
}

#[inline(never)]
fn save(v: &V, p: &str) -> anyhow::Result<()> {
    fu::write_value(v, p)
}

#[inline(never)]
fn other(a: u64, b: &str) -> anyhow::Error {
    anyhow::anyhow!("other {a} {b}")
}

#[inline(never)]
fn save2(v: &V, p: &str) -> anyhow::Result<()> {
    fu::write_value(v, p)
}

#[derive(Serialize)]
pub struct BucketGuard {
    last_bucket: u64,
    bucket_millis: std::num::NonZeroU64,
}

#[inline(never)]
fn save_guard(g: &BucketGuard, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Px {
    open_px: f64,
    close_px: f64,
    high_px: f64,
    low_px: f64,
    mark_px: f64,
    oracle_px: f64,
}

#[inline(never)]
fn save_px(g: &Px, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Px0 {
    entry_px: f64,
    exit_px: f64,
    high_px: f64,
    low_px: f64,
    mark_px: f64,
    last_px: f64,
}

#[inline(never)]
fn save_px0(g: &Px0, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Px1 {
    bid_px: f64,
    ask_px: f64,
    high_px: f64,
    low_px: f64,
    mark_px: f64,
    settle_price: f64,
}

#[inline(never)]
fn save_px1(g: &Px1, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Px2 {
    funding: f64,
    premium: f64,
    high_px: f64,
    low_px: f64,
    mark_px: f64,
    index_px_value: f64,
}

#[inline(never)]
fn save_px2(g: &Px2, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Hu0 {
    last_hlp_cancel_time: f64,
    post_only_until_time: f64,
    post_only_until_height: u64,
    spot_twap_tracker: f64,
}

#[inline(never)]
fn save_hu0(g: &Hu0, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Hu1 {
    fee_schedule: f64,
    referral_bucket_millis: u64,
    total_fees_collected: f64,
}

#[inline(never)]
fn save_hu1(g: &Hu1, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Hu2 {
    open_interest: f64,
    post_only_until_height: u64,
    mark_px: f64,
}

#[inline(never)]
fn save_hu2(g: &Hu2, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Hv0 {
    k0_field_0_xxxxxxxxxxx: u64,
    k0_field_1_xxxxxxxxxxx: u64,
    post_only_until_height: u64,
    k0_field_3_xxxxxxxxxxx: u64,
    k0_field_4_xxxxxxxxxxx: u64,
    k0_field_5_xxxxxxxxxxx: u64,
}

#[inline(never)]
fn save_hv0(g: &Hv0, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Hv1 {
    k1_field_0_xxxxxxxxxxx: u64,
    k1_field_1_xxxxxxxxxxx: u64,
    referral_bucket_millis: u64,
    k1_field_3_xxxxxxxxxxx: u64,
    k1_field_4_xxxxxxxxxxx: u64,
    k1_field_5_xxxxxxxxxxx: u64,
}

#[inline(never)]
fn save_hv1(g: &Hv1, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Hv2 {
    k2_field_0_xxxxxxxxxxx: u64,
    k2_field_1_xxxxxxxxxxx: u64,
    k2_field_2_xxxxxxxxxxx: u64,
    k2_field_3_xxxxxxxxxxx: u64,
    k2_field_4_xxxxxxxxxxx: u64,
    k2_field_5_xxxxxxxxxxx: u64,
}

#[inline(never)]
fn save_hv2(g: &Hv2, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Hv3 {
    k3_field_0_xxxxxxxxxxx: u64,
    k3_field_1_xxxxxxxxxxx: u64,
    k3_field_2_xxxxxxxxxxx: u64,
    k3_field_3_xxxxxxxxxxx: u64,
    k3_field_4_xxxxxxxxxxx: u64,
    k3_field_5_xxxxxxxxxxx: u64,
}

#[inline(never)]
fn save_hv3(g: &Hv3, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum HcmMode {
    Disabled,
    ReduceOnly,
    Enabled,
}

#[derive(Serialize)]
pub struct Mv0 {
    k0_mode_0: HcmMode,
    k0_mode_1: HcmMode,
    k0_mode_2: HcmMode,
    k0_mode_3: HcmMode,
    k0_mode_4: HcmMode,
    hcm: HcmMode,
}

#[inline(never)]
fn save_mv0(g: &Mv0, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Mv1 {
    k1_mode_0: HcmMode,
    k1_mode_1: HcmMode,
    k1_mode_2: HcmMode,
    k1_mode_3: HcmMode,
    k1_mode_4: HcmMode,
    hcm: HcmMode,
}

#[inline(never)]
fn save_mv1(g: &Mv1, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Mv2 {
    k2_mode_0: HcmMode,
    k2_mode_1: HcmMode,
    k2_mode_2: HcmMode,
    k2_mode_3: HcmMode,
    k2_mode_4: HcmMode,
    hcm: HcmMode,
}

#[inline(never)]
fn save_mv2(g: &Mv2, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Mv3 {
    k3_mode_0: HcmMode,
    k3_mode_1: HcmMode,
    k3_mode_2: HcmMode,
    k3_mode_3: HcmMode,
    k3_mode_4: HcmMode,
    hcm: HcmMode,
}

#[inline(never)]
fn save_mv3(g: &Mv3, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}


use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::collections::btree_map;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("0x")?;
        for b in self.0 { write!(f, "{:02x}", b)?; }
        Ok(())
    }
}
impl Serialize for Validator {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.serialize(s) }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Validator(pub Address);

impl Serialize for Address {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(self) }
}

pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum L1Iter<'a, K, V> { Small(std::collections::vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
impl<'a, K, V> Iterator for L1Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self { Self::Small(i) => i.next().map(|(k, v)| (k, v)), Self::Large(i) => i.next() }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { Self::Small(i) => i.size_hint(), Self::Large(i) => i.size_hint() }
    }
}
impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> L1Iter<'_, K, V> {
        match self { Self::Small(d) => L1Iter::Small(d.iter()), Self::Large(m) => L1Iter::Large(m.iter()) }
    }
}
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(IterWrap(self.iter())) }
}
pub struct IterWrap<'a, K, V>(pub L1Iter<'a, K, V>);
impl<'a, K, V> Iterator for IterWrap<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> { self.0.next() }
    fn size_hint(&self) -> (usize, Option<usize>) { self.0.size_hint() }
}

#[derive(Serialize)]
pub struct Ev0 {
    k0_height: u64,
    k0_time: f64,
    user_to_evm_to_l1_wei_remaining: L1Map<Address, u64>,
}

#[inline(never)]
fn save_ev0(g: &Ev0, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Ev1 {
    k1_height: u64,
    put: L1Map<Address, u64>,
}

#[inline(never)]
fn save_ev1(g: &Ev1, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Ew2 {
    k2_f0: u64,
    k2_f1: u64,
    k2_f2: u64,
    k2_f3: u64,
    k2_f4: u64,
    user_to_evm_to_l1_wei_remaining: L1Map<Address, u64>,
}

#[inline(never)]
fn save_ew2(g: &Ew2, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Ew3 {
    k3_f0: u64,
    k3_f1: u64,
    k3_f2: u64,
    k3_f3: u64,
    k3_f4: u64,
    put: L1Map<Address, u64>,
}

#[inline(never)]
fn save_ew3(g: &Ew3, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Ew4 {
    k4_f0: u64,
    k4_f1: u64,
    k4_f2: u64,
    k4_f3: u64,
    k4_f4: u64,
    user_to_evm_to_l1_wei_remaining: L1Map<Address, u64>,
}

#[inline(never)]
fn save_ew4(g: &Ew4, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Ew5 {
    k5_f0: u64,
    k5_f1: u64,
    k5_f2: u64,
    k5_f3: u64,
    k5_f4: u64,
    put: L1Map<Address, u64>,
}

#[inline(never)]
fn save_ew5(g: &Ew5, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub enum QuoteTokenStatus {
    Enabled,
    Disabled,
}

#[derive(Serialize)]
pub struct Px0m {
    x0_f0: u64,
    x0_f1: u64,
    x0_f2: u64,
    x0_f3: u64,
    x0_f4: u64,
    validator_to_staged_rewards: L1Map<Validator, u64>,
}

#[inline(never)]
fn save_px0m(g: &Px0m, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Px1m {
    x1_f0: u64,
    x1_f1: u64,
    x1_f2: u64,
    x1_f3: u64,
    x1_f4: u64,
    validator_to_staged_rewards: L1Map<Validator, u64>,
}

#[inline(never)]
fn save_px1m(g: &Px1m, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct VsKey(pub Address);
impl Serialize for VsKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.serialize(s) }
}

#[derive(Serialize)]
pub struct Vs0m {
    vs0_f0: u64,
    vs0_f1: u64,
    vs0_f2: u64,
    vs0_f3: u64,
    vs0_f4: u64,
    validator_to_state: L1Map<VsKey, [u64; 3]>,
}

#[inline(never)]
fn save_vs0m(g: &Vs0m, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Vs1m {
    vs1_f0: u64,
    vs1_f1: u64,
    vs1_f2: u64,
    vs1_f3: u64,
    vs1_f4: u64,
    validator_to_state: L1Map<VsKey, [u64; 3]>,
}

#[inline(never)]
fn save_vs1m(g: &Vs1m, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct UsKey(pub Address);
impl Serialize for UsKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.serialize(s) }
}

#[derive(Serialize)]
pub struct Us0m {
    us0_f0: u64,
    us0_f1: u64,
    us0_f2: u64,
    us0_f3: u64,
    us0_f4: u64,
    user_states: L1Map<UsKey, [u64; 3]>,
}

#[inline(never)]
fn save_us0m(g: &Us0m, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Us1m {
    us1_f0: u64,
    us1_f1: u64,
    us1_f2: u64,
    us1_f3: u64,
    us1_f4: u64,
    user_states: L1Map<UsKey, [u64; 3]>,
}

#[inline(never)]
fn save_us1m(g: &Us1m, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RsKey(pub Address);
impl Serialize for RsKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.serialize(s) }
}

#[derive(Serialize)]
pub struct Rs0m {
    rs0_f0: u64,
    rs0_f1: u64,
    rs0_f2: u64,
    rs0_f3: u64,
    rs0_f4: u64,
    retired_signers: L1Map<RsKey, [u64; 4]>,
}

#[inline(never)]
fn save_rs0m(g: &Rs0m, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Rs1m {
    rs1_f0: u64,
    rs1_f1: u64,
    rs1_f2: u64,
    rs1_f3: u64,
    rs1_f4: u64,
    retired_signers: L1Map<RsKey, [u64; 4]>,
}

#[inline(never)]
fn save_rs1m(g: &Rs1m, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PrKey(pub Address);
impl Serialize for PrKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.serialize(s) }
}

#[derive(Serialize)]
pub struct Pr0m {
    pr0_f0: u64,
    pr0_f1: u64,
    pr0_f2: u64,
    pr0_f3: u64,
    pr0_f4: u64,
    proposals: L1Map<PrKey, [u64; 17]>,
}

#[inline(never)]
fn save_pr0m(g: &Pr0m, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[derive(Serialize)]
pub struct Pr1m {
    pr1_f0: u64,
    pr1_f1: u64,
    pr1_f2: u64,
    pr1_f3: u64,
    pr1_f4: u64,
    proposals: L1Map<PrKey, [u64; 17]>,
}

#[inline(never)]
fn save_pr1m(g: &Pr1m, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

fn main() {
    black_box(save_vs0m as fn(&Vs0m, &str) -> anyhow::Result<()>);
    black_box(save_vs1m as fn(&Vs1m, &str) -> anyhow::Result<()>);
    black_box(save_us0m as fn(&Us0m, &str) -> anyhow::Result<()>);
    black_box(save_us1m as fn(&Us1m, &str) -> anyhow::Result<()>);
    black_box(save_rs0m as fn(&Rs0m, &str) -> anyhow::Result<()>);
    black_box(save_rs1m as fn(&Rs1m, &str) -> anyhow::Result<()>);
    black_box(save_pr0m as fn(&Pr0m, &str) -> anyhow::Result<()>);
    black_box(save_pr1m as fn(&Pr1m, &str) -> anyhow::Result<()>);
    black_box(save_px0m as fn(&Px0m, &str) -> anyhow::Result<()>);
    black_box(save_px1m as fn(&Px1m, &str) -> anyhow::Result<()>);
    black_box(save_ew2 as fn(&Ew2, &str) -> anyhow::Result<()>);
    black_box(save_ew3 as fn(&Ew3, &str) -> anyhow::Result<()>);
    black_box(save_ew4 as fn(&Ew4, &str) -> anyhow::Result<()>);
    black_box(save_ew5 as fn(&Ew5, &str) -> anyhow::Result<()>);
    black_box(save_ev0 as fn(&Ev0, &str) -> anyhow::Result<()>);
    black_box(save_ev1 as fn(&Ev1, &str) -> anyhow::Result<()>);
    black_box(save_mv0 as fn(&Mv0, &str) -> anyhow::Result<()>);
    black_box(save_mv1 as fn(&Mv1, &str) -> anyhow::Result<()>);
    black_box(save_mv2 as fn(&Mv2, &str) -> anyhow::Result<()>);
    black_box(save_mv3 as fn(&Mv3, &str) -> anyhow::Result<()>);
    black_box(save_hv0 as fn(&Hv0, &str) -> anyhow::Result<()>);
    black_box(save_hv1 as fn(&Hv1, &str) -> anyhow::Result<()>);
    black_box(save_hv2 as fn(&Hv2, &str) -> anyhow::Result<()>);
    black_box(save_hv3 as fn(&Hv3, &str) -> anyhow::Result<()>);
    black_box(save_hu0 as fn(&Hu0, &str) -> anyhow::Result<()>);
    black_box(save_hu1 as fn(&Hu1, &str) -> anyhow::Result<()>);
    black_box(save_hu2 as fn(&Hu2, &str) -> anyhow::Result<()>);
    black_box(save_px0 as fn(&Px0, &str) -> anyhow::Result<()>);
    black_box(save_px1 as fn(&Px1, &str) -> anyhow::Result<()>);
    black_box(save_px2 as fn(&Px2, &str) -> anyhow::Result<()>);
    black_box(save_px as fn(&Px, &str) -> anyhow::Result<()>);
    black_box(save_guard as fn(&BucketGuard, &str) -> anyhow::Result<()>);
    black_box(save2 as fn(&V, &str) -> anyhow::Result<()>);
    black_box(other as fn(u64, &str) -> anyhow::Error);
    black_box(save as fn(&V, &str) -> anyhow::Result<()>);
}
