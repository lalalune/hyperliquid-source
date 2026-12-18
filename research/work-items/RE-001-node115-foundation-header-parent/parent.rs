// RE-001 #3906, retained users of the inner L1Map drops.
include!("main.rs");

#[unsafe(no_mangle)]
pub fn keep() {
    black_box(drop_in_place::<Parent> as *const ());
    black_box(drop_in_place::<L1Map<Address, TimeoutSignature>> as *const ());
    #[cfg(tree)]
    black_box(drop_in_place::<std::collections::BTreeMap<Address, TimeoutSignature>> as *const ());
    black_box(walk as *const ());
}

#[inline(never)]
fn walk(s: std::collections::BTreeMap<Address, Signature>, f: fn(Address, Signature)) {
    for (key, value) in s {
        f(key, value)
    }
}
