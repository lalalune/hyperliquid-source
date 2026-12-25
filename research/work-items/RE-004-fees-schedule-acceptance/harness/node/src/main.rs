//! Keeps the acceptance test alive. The binary is compiled, never run.
use l1::fees::{FeeSchedule, RateMap};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let schedule = FeeSchedule {
        vip: vec![],
        mm: vec![],
        staking: vec![],
        destinations: base::L1Map::Small(Default::default()),
        rates: RateMap { cross: 0., add: 0., spot_cross: 0., spot_add: 0. },
        referral_discount: 0.,
        referrer_keep: 0.,
    };
    println!("{}", std::hint::black_box(&schedule).is_valid());
}
