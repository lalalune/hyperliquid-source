// MIT.
use referral_types::ReferrerCumStats;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let mut m = std::collections::BTreeMap::new();
    let n = std::env::args().count() as u64;
    m.insert(n, ReferrerCumStats { cum_vlm: n as f64, cum_rewarded_fees_since_referred: 1.5, cum_fees_rewarded_to_referrer: 2.5 });
    println!("{}", referral_rmp_user::run(&m) + referral_rmp_user::company(n as usize));
}
