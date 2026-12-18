use revm_context_interface::result::InvalidTransaction;
fn main() {
    std::hint::black_box(<InvalidTransaction as std::fmt::Display>::fmt as *const ());
}
