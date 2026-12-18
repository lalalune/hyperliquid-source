use primitive_types::{H160, H256};
fn main() {
    std::hint::black_box(H160::random as fn() -> H160);
    std::hint::black_box(H256::random as fn() -> H256);
}
