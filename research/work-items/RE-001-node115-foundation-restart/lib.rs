#![forbid(unsafe_code)]

extern crate self as node115_base;
use integrated::daily_liner;
#[path = "../../../src/node115-base/src/restart.rs"]
mod restart;

include!("../../../src/node-runtime/src/restart/threshold.rs");

pub fn expand(path: &str) -> String {
    node115_base::restart::expand_home(path, || &global_constants::STATIC_CONFIG.home_dir)
}
