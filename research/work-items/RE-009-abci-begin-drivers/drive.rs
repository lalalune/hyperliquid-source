use rayon::prelude::*;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Entry([u64; 36]);
pub type Context = std::mem::MaybeUninit<u64>;
unsafe extern "Rust" {
    fn single(ctx: &mut Context, entry: &mut Entry);
    fn apply(ctx: &mut Context, entry: &mut Entry);
}
#[inline(never)]
pub fn visit(ctx: &mut Context, e: &mut Entry) {
    unsafe { apply(ctx, e) }
}
#[inline(never)]
pub fn direct(ctx: &mut Context, e: &mut Entry) {
    unsafe { single(ctx, e) }
}
#[unsafe(no_mangle)]
pub fn inner(entries: &mut [Entry]) {
    entries
        .par_iter_mut()
        .for_each(|x| direct(&mut Context::uninit(), x))
}

#[repr(C)]
pub struct Group(Vec<Entry>, [u64; 61]);
#[unsafe(no_mangle)]
pub fn outer(groups: &mut [Group]) {
    groups
        .par_iter_mut()
        .flat_map(|g| g.0.par_iter_mut())
        .for_each(|x| visit(&mut Context::uninit(), x))
}
const _: () = assert!(size_of::<Group>() == 512 && size_of::<Entry>() == 288);
