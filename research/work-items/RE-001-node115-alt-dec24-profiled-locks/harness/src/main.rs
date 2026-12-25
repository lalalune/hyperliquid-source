//! Closures under the profiled locks of node #115, one function per compared address.
mod alloc;
pub mod lock;
pub mod model;
pub mod mutex;
pub mod reads;
pub mod store;
fn main() {
    reads::keep();
    store::keep();
}
