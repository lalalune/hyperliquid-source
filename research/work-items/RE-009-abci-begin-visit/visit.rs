use rayon::prelude::*;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Entry([u64; 36]);
pub type Context = std::mem::MaybeUninit<u64>;
unsafe extern "Rust" {
    fn apply(ctx: &mut Context, entry: &mut Entry);
}
#[inline(never)]
pub fn visit(ctx: &mut Context, e: &mut Entry) {
    unsafe { apply(ctx, e) }
}
#[unsafe(no_mangle)]
pub fn inner(entries: &mut [Entry]) {
    entries
        .par_iter_mut()
        .for_each(|x| visit(&mut Context::uninit(), x))
}
