#![forbid(unsafe_code)]
use parking_lot::{Mutex, RwLock};
use rustc_hash::FxHashMap;
use std::{collections::HashMap, sync::LazyLock, time::Instant};
#[path = "../../../src/node115-base/src/limited_display.rs"]
mod limited_display;
#[path = "../../../src/node115-base/src/lock_id.rs"]
mod lock_id;
#[path = "../../../src/node115-base/src/occurrences.rs"]
mod occurrences;
use lock_id::{CodeLocation, LockIdentity, LockOrderWitness};

static RANDOM: LazyLock<RwLock<HashMap<u64, String>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));
static NAMES: LazyLock<RwLock<FxHashMap<LockIdentity, String>>> =
    LazyLock::new(|| RwLock::new(FxHashMap::default()));
type Ordering = FxHashMap<(LockIdentity, LockIdentity), LockOrderWitness>;
static ORDER: LazyLock<RwLock<Ordering>> = LazyLock::new(|| RwLock::new(FxHashMap::default()));
type Events = FxHashMap<CodeLocation, (Instant, u64)>;
static COUNTERS: LazyLock<Mutex<Events>> = LazyLock::new(|| Mutex::new(FxHashMap::default()));

fn main() {
    RANDOM.write().insert(std::hint::black_box(7), String::new());
    std::hint::black_box(RANDOM.read().len());
    std::hint::black_box(&NAMES);
    std::hint::black_box(&ORDER);
    std::hint::black_box(&COUNTERS);
}
