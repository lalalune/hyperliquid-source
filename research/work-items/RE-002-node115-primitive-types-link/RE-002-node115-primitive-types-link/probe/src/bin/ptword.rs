use primitive_types::U256;

fn main() {
    std::hint::black_box(U256::from_big_endian as fn(&[u8]) -> U256);
}
