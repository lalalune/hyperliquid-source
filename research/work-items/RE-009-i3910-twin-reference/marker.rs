// Retain the two zero-sized marker methods. No writer operation is needed.
#![forbid(unsafe_code)]
pub mod root_dispatch;
pub mod snapshot_root;
pub mod tracker_name;
fn main() {
    let marker: &dyn root_dispatch::RootInput<std::io::Sink> = &tracker_name::Marker;
    std::hint::black_box(marker);
}
