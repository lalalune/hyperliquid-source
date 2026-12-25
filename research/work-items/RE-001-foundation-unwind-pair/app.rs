include!("jem.rs");
use share::{Record, Value};
include!("rows.rs");
#[unsafe(no_mangle)]
pub fn downstream() {
    exercise()
}
