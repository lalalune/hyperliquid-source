//! Entry points kept alive for the offline comparison. The program is not run.
use set_fee_schedule::{Address, Schedule, Tiers, Update, l1_map::L1Map, remove_weight, set_fee_schedule, set_weight};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Second users of the clone and drop code, so that it stays out of line as in the target.
#[inline(never)]
fn copy(schedule: &Schedule) -> Schedule {
    schedule.clone()
}

#[inline(never)]
fn drop_update(update: Update) {
    drop(update)
}

#[inline(never)]
fn drop_tiers(tiers: Tiers) {
    drop(tiers)
}

#[inline(never)]
fn drop_map(map: L1Map<Address, u64>) {
    drop(map)
}

fn main() {
    for f in [set_fee_schedule as *const (), set_weight as _, remove_weight as _, copy as _, drop_update as _,
        drop_tiers as _, drop_map as _]
    {
        std::hint::black_box(f);
    }
}
