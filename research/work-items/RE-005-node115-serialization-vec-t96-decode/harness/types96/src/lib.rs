pub struct T96(pub [u64; 12]);

#[inline(never)]
pub fn grow_host(v: &mut Vec<T96>, a: T96) {
    v.push(a);
}
