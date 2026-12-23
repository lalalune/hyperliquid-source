use ruint::aliases::U256;

#[inline(never)]
fn sum(a: U256, b: U256, modulus: U256) -> U256 {
    a.add_mod(b, modulus)
}
fn main() {
    let x = std::hint::black_box(U256::MAX);
    std::hint::black_box(sum(x, x, x));
}
