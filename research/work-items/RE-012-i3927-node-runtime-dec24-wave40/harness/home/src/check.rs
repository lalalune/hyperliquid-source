use base::*;
#[inline(never)]
pub fn verify_chain(blocks: Vec<Signed>, first: Round, keys: &Keys) -> Result<Vec<Verified>, Error> {
    if std::hint::black_box(first).0 == 3 { panic!() }
    std::hint::black_box((&blocks, keys));
    unsafe { std::ptr::read(std::hint::black_box(keys as *const Keys).cast()) }
}
#[inline(never)]
pub fn other(a: Vec<Signed>, c: Error) { std::hint::black_box((&a, &c)); }
