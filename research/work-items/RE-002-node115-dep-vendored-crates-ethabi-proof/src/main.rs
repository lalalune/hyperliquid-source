// Retain the public encoder through ThinLTO. This probe is only compiled.
fn main() {
    std::hint::black_box(ethabi::encode as fn(&[ethabi::Token]) -> Vec<u8>);
}
