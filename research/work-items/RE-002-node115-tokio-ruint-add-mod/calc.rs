use ruint::aliases::U256;
#[inline(never)]
pub fn add_in_place(values: &mut [U256;3]) {
    values[0] = values[0].add_mod(values[1], values[2]);
}
#[inline(never)]
pub fn add_one(base: U256, limit: U256) -> U256 {
    base.add_mod(U256::ONE, limit)
}
#[inline(never)]
pub fn add_twice(a: U256, b: U256, c: U256, modulus: U256) -> U256 {
    a.add_mod(b, modulus).add_mod(c, modulus)
}
#[inline(never)]
pub fn pow_in_place(values: &mut [U256;2]) {
    values[0] = values[0].pow(values[1]);
}
#[inline(never)]
pub fn pow_twice(a: U256, b: U256, c: U256) -> U256 {
    a.pow(b).pow(c)
}
#[inline(never)]
pub fn twice_pow(base: U256, exp: U256) -> U256 {
    base.pow(exp).wrapping_add(base)
}
