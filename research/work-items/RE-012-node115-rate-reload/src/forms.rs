// Shared by the source controls in bin/. Each control is its own program, because
// forms compiled together change each other.
#[path = "store.rs"]
mod store;

use net_utils::rate_config::MultiplierStore;
use node115_base::limited_display::LimitedDisplay;
use node115_base::time::{NaiveDateTime, Sample};
use rate_reload::Gate;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct Tracker<S: MultiplierStore> {
    path: String,
    factor: u64,
    checks: Gate,
    error: Option<S::Error>,
    modified: NaiveDateTime,
    store: S,
}

macro_rules! attempt {
    ($s:ident, $path:ident, $stamp:ident, $fields:expr) => {
        match $s.store.load($path) {
            Ok(value) => {
                $s.factor = value;
                $s.modified = $stamp;
                $s.error = None;
                let _ = node115_base::build_mode::cached_arguments();
                return true;
            }
            Err(error) => {
                $s.store.report_with(
                    $fields,
                    format_args!(
                        "{}",
                        LimitedDisplay(format_args!(
                            "Error updating FileModTimeTracker for {}: {error}",
                            $s.path
                        ))
                    ),
                );
                $s.error = Some(error);
            }
        }
    };
}

macro_rules! reload {
    ($s:ident, $path:ident, $body:block) => {
        #[inline(never)]
        #[track_caller]
        pub fn reload<S: MultiplierStore>($s: &mut Tracker<S>) -> bool {
            if !$s.checks.tick(Sample($s.store.now())) {
                return false;
            }
            let $path = $s.path.as_str();
            $body
            false
        }
    };
}

fn main() {
    std::hint::black_box(reload::<store::Json> as *const ());
}
