#[path = "../../../src/node115-base/src/l1_map.rs"]
pub mod l1_map;
use l1_map::L1Map;
include!("rows.rs");
#[unsafe(no_mangle)]
pub fn upstream() { exercise() }
