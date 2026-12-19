use ruint::aliases::U256;
use std::fmt::Debug;
use std::ops::Range;
fn main() {
    std::hint::black_box((
        owned as *const (),
        borrowed as *const (),
        <U256 as Debug>::fmt as *const (),
        <&U256 as Debug>::fmt as *const (),
        <Box<U256> as Debug>::fmt as *const (),
        <&Range<usize> as Debug>::fmt as *const (),
        <Range<usize> as Debug>::fmt as *const (),
    ));
}

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn owned(value: &Box<U256>) -> &dyn Debug {
    value
}
#[inline(never)]
pub fn borrowed<'a>(value: &'a &U256) -> &'a dyn Debug {
    value
}
