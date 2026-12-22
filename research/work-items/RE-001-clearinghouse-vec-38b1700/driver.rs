use house::Clearinghouse;
#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
type Rows = Vec<Clearinghouse>;
fn main() {
    std::hint::black_box(serde_json::from_str::<Rows> as *const ());
}
