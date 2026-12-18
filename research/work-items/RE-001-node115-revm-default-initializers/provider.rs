fn main() {
    std::hint::black_box(revm_precompile::crypto as *const ());
}
