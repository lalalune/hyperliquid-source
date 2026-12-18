use ruint::aliases::U256;

#[inline(never)]
pub fn add_all(data: [U256; 3], modulus: U256) -> U256 {
    let head = data[0].add_mod(data[1], modulus);
    head.add_mod(data[2], modulus)
}

#[inline(never)]
pub fn combine(values: [U256; 2], modulus: U256) -> U256 {
    values[0].add_mod(values[1], modulus)
}

#[inline(never)]
pub fn fold_power(data: [U256; 2], exp: U256) -> U256 {
    data[0].pow(exp).wrapping_add(data[1].pow(exp))
}

#[inline(never)]
pub fn square(base: U256) -> U256 {
    base.pow(U256::from(2))
}
