use node115_base::{critical_handler::SiteStats, lock_id::CodeLocation};
use rustc_hash::FxHashMap;
use std::hint::black_box;
#[unsafe(no_mangle)]
pub fn retain() {
    type Repeats = FxHashMap<(CodeLocation, bool), node115_base::crit_msg::RepeatState>;
    black_box(Repeats::entry as *const ());
    black_box(Repeats::try_reserve as *const ());
    black_box(FxHashMap::<CodeLocation, SiteStats>::entry as *const ());
    black_box(FxHashMap::<CodeLocation, (SiteStats, bool)>::entry as *const ());
    black_box(FxHashMap::<CodeLocation, SiteStats>::try_reserve as *const ());
    black_box(FxHashMap::<CodeLocation, (SiteStats, bool)>::try_reserve as *const ());
}
