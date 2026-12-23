#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;

fn main() {
    #[cfg(both)]
    std::hint::black_box(serde_json::from_str::<Vec<row::ActionLayout>> as *const ());
    std::hint::black_box(serde_json::from_str::<Vec<row::DelayedAction>> as *const ());
}
