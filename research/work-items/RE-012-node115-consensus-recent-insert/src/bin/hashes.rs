include!("../common.rs");

inst!(HASHES: u64, [u64; 4]);

fn main() {
    HASHES::keep();
}
