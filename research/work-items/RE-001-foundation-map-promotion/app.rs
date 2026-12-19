include!("jem.rs");
use share::l1_map::L1Map;
include!("rows.rs");
#[unsafe(no_mangle)]
pub fn downstream() { exercise() }
