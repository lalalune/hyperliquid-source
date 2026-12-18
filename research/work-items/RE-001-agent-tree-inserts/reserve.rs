
#[inline(never)]
pub fn prepare(v: &mut Vec<Address>, count: usize) {
    v.reserve(count);
}
