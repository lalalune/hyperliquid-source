//! Scoped reads of node #115, one function per compared address.
#[path = "../../../../../../src/node115-base/src/l1_map.rs"]
pub mod l1_map;
pub mod lock;
pub mod model;
mod owned;
pub mod stream_msg;
fn main() {
    base::retain_vec();
    base::retain();
    stream_msg::keep();
    std::hint::black_box(owned::drive as *const ());
}
