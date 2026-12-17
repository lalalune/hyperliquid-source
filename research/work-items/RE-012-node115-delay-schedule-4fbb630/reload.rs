#[path = "../store.rs"]
mod store;
use net_utils::rate_config::MultiplierStore;
use node115_base::limited_display::LimitedDisplay;
use node115_base::time::{NaiveDateTime, Sample};
use rate_reload::Gate;
use std::{collections::{BTreeMap,VecDeque},net::Ipv4Addr};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(serde::Deserialize)]
enum Ranks {
    Small(VecDeque<(Ipv4Addr,u64)>),
    Large(BTreeMap<Ipv4Addr,u64>),
}

#[derive(serde::Deserialize)]
#[repr(C)]
struct DelayConfig {
    ranks: Ranks,
    enabled: bool,
}

#[repr(C)]
pub struct Tracker {
    path: String,
    value: DelayConfig,
    checks: Gate,
    error: Option<anyhow::Error>,
    modified: NaiveDateTime,
    store: store::Json,
}

#[inline(never)]
#[track_caller]
fn load(path: &str) -> anyhow::Result<DelayConfig> {
    let text = std::fs::read_to_string(path)?;
    let config = serde_json::from_str(&text)?;
    std::hint::black_box(std::panic::Location::caller());
    Ok(config)
}

#[inline(never)]
#[track_caller]
#[unsafe(no_mangle)]
pub fn reload(s: &mut Tracker) -> bool {
    if !s.checks.tick(Sample(s.store.now())) { return false; }
    let path = s.path.as_str();
    let result = s.store.modified(path);
    let Ok(stamp) = result else { return false };
    if stamp > s.modified {
        match load(path) {
            Ok(value) => {
                s.value = value;
                s.modified = stamp;
                s.error = None;
                let _ = node115_base::build_mode::cached_arguments();
                return true;
            }
            Err(error) => {
                s.store.report_with(
                    s.store.log_fields(),
                    format_args!(
                        "{}",
                        LimitedDisplay(format_args!(
                            "Error updating FileModTimeTracker for {}: {error}",
                            s.path
                        ))
                    ),
                );
                s.error = Some(error);
            }
        }
    }
    false
}

fn main() {
    std::hint::black_box(reload as *const ());
}
