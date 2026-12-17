use node115_oracle_nested_keys::{native_filter::Walk, tree_probes};
fn main() {
    std::hint::black_box(tree_probes());
    std::hint::black_box(Walk::next as *const ());
}
