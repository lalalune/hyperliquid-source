include!("jem.rs");
use share::{Annotation, Value};
include!("rows.rs");
#[unsafe(no_mangle)]
pub fn downstream() {
    exercise()
}
