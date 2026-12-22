include!("jem.rs");
use share::{Spot, Value};
include!("rows.rs");
#[unsafe(no_mangle)]
pub fn downstream() {
    exercise()
}
