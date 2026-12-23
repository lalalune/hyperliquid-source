#![allow(dead_code)]
use indexmap::IndexMap;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub type UserAddress = [u8; 20];
#[derive(Clone, Copy, Default)]
pub struct SecondarySplitRow { pub a: u64, pub b: u64, pub c: u64, pub d: u64 }
#[derive(Clone, Copy)]
pub struct SpotReferralCredit { pub amount: u64, pub recipient: UserAddress }
#[derive(Clone)]
pub struct SpotBuilderCredit { pub shares: Vec<SecondarySplitRow>, pub amount: u64, pub address: UserAddress }
pub struct SpotFeeBreakdown {
    pub referral: Option<SpotReferralCredit>,
    pub builder: Option<SpotBuilderCredit>,
    pub debit: u64, pub rebate: u64, pub trial: u64, pub split: [i64; 2],
}
#[repr(u8)]
#[derive(Clone, Copy)]
pub enum SpotPricingMode { Standard = 0, Fifth = 1, Scaled = 2 }
pub struct SpotBuilderOrder { pub shares: Vec<SecondarySplitRow>, pub fee_rate: u64, pub address: UserAddress }
pub struct SpotFeePricing { pub multiplier: Option<f64>, pub scale: f64, pub settle: bool, pub pricing: SpotPricingMode }
pub struct SpotFeeRequest<'a> {
    pub user: UserAddress, pub notional: u64, pub cross: bool, pub builder: Option<&'a SpotBuilderOrder>, pub mode: u8, pub pricing: SpotFeePricing,
}
pub struct SpotFeeTracker { pub rates: [f64; 4], pub cell: std::cell::Cell<u64> }
impl SpotFeeTracker {
    #[inline(never)]
    pub fn spot_fee_breakdown(&self, req: &SpotFeeRequest) -> SpotFeeBreakdown {
        let m = req.pricing.multiplier.unwrap_or(0.0) * req.pricing.scale;
        let lane = if req.cross { self.rates[2] } else { self.rates[3] };
        let debit = req.notional.wrapping_add(self.cell.get()).wrapping_add(req.mode as u64);
        SpotFeeBreakdown { referral: if req.pricing.settle { Some(SpotReferralCredit { amount: debit, recipient: req.user }) } else { None },
            builder: black_box(None), debit, rebate: (m * lane) as u64, trial: req.pricing.pricing as u64, split: [req.builder.is_some() as i64; 2] }
    }
}
#[derive(Clone, Copy)]
pub enum Destination { A(UserAddress), B(UserAddress) }
#[repr(C)]
pub struct Outcome { pub name: String, pub pad: [u64; 11], pub fee_multiplier: f64, pub destination: Result<Destination, u8> }
impl Default for Outcome { fn default() -> Self { Outcome { name: String::new(), pad: [0; 11], fee_multiplier: 0.0, destination: Err(0) } } }
pub struct OutcomeFeePreview { pub breakdown: SpotFeeBreakdown, pub extra: u64, pub destination: Destination }
#[repr(C)]
pub struct State { pub pad: [u64; 18], pub outcomes: IndexMap<u64, Outcome>, pub pad2: [u64; 19], pub scale: f64 }

impl State {
    pub fn outcome(&self, id: u64) -> Result<&Outcome, u8> { self.outcomes.get(&id).ok_or(4) }
    #[inline(never)]
    pub fn outcome_fee_preview(&self, mode: u8, user: &UserAddress, outcome: u64, extra: u64, notional: u64, tracker: &SpotFeeTracker) -> Result<OutcomeFeePreview, u8> {
                let breakdown = tracker.spot_fee_breakdown(&SpotFeeRequest {
            pricing: SpotFeePricing { scale: self.scale, settle: false, pricing: SpotPricingMode::Scaled, multiplier: Some(self.outcome(outcome)?.fee_multiplier) },
            notional, builder: None, user: *user, cross: true, mode });
        let row = self.outcome(outcome)?;
        let destination = row.destination?;
        Ok(OutcomeFeePreview { breakdown, extra, destination })
    }
}

fn exercise<K: Copy + Eq + std::hash::Hash, V: Default>(m: &mut IndexMap<K, V>, k: &K) {
    black_box(m.get(black_box(k)));
    black_box(m.get_mut(black_box(k)));
    black_box(m.get_index_of(black_box(k)));
    black_box(m.get_full(k));
    black_box(m.insert(*k, V::default()));
    black_box(m.entry(*k).or_default());
    black_box(m.contains_key(k));
    black_box(m.swap_remove(k));
    black_box(m.shift_remove(k));
}

#[inline(never)]
fn caller(s: &State, t: &SpotFeeTracker) -> bool {
    s.outcome_fee_preview(black_box(1), black_box(&[0; 20]), black_box(3), black_box(4), black_box(5), t).is_ok()
}

fn main() {
    macro_rules! users {
        ($($payload:ty),*) => { $(exercise(black_box(&mut IndexMap::<u64, $payload>::new()), black_box(&42u64));)* };
    }
    users!(Outcome, u64, [u64; 1], [u64; 2], [u64; 4], (String, [u64; 1]), (Vec<u64>, [u64; 1]), (bool, [u64; 3]), [u64; 13]);
    let s = State { pad: [0; 18], outcomes: IndexMap::new(), pad2: [0; 19], scale: 1.0 };
    let t = SpotFeeTracker { rates: [0.0; 4], cell: Default::default() };
    black_box(caller(black_box(&s), black_box(&t)));
}
