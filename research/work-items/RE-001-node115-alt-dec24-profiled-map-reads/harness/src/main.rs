//! Closures under the profiled locks of node #115, one function per compared address.
mod alloc;
#[path = "../../../../../src/node115-base/src/l1_map.rs"]
pub mod l1_map;
pub mod lock;
pub mod model;
pub mod reads;
fn main() {
    reads::keep();
}
