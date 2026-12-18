//! Compile-only probe for two apply_block batch collectors. Payloads model layout only.
//! The adapter keeps the out-of-line iterator driver visible in both specializations.
use rayon::iter::plumbing::UnindexedConsumer;
use rayon::prelude::*;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
struct Driver<I>(I);
impl<I: ParallelIterator> ParallelIterator for Driver<I> {
    type Item = I::Item;
    #[inline(always)]
    fn drive_unindexed<C: UnindexedConsumer<Self::Item>>(self, consumer: C) -> C::Result {
        drive(self.0, consumer)
    }
    fn opt_len(&self) -> Option<usize> {
        self.0.opt_len()
    }
}
type Group<'a> = (&'a u64, Vec<Result<(), ([String; 4], [u64; 2])>>);
type Checked<'a> = (&'a u64, Vec<[String; 6]>);
unsafe extern "Rust" {
    fn prepare<'a>(ctx: &u64, g: Group<'a>) -> Checked<'a>;
}
#[unsafe(no_mangle)]
pub fn collect<'a>(ctx: &u64, v: Vec<Group<'a>>) -> Vec<Checked<'a>> {
    Driver(v.into_par_iter().map(|g| unsafe { prepare(ctx, g) })).collect()
}

#[inline(never)]
fn drive<I: ParallelIterator, C: UnindexedConsumer<I::Item>>(i: I, c: C) -> C::Result {
    i.drive_unindexed(c)
}
const _: () = {
    assert!(size_of::<Result<(), ([String; 4], [u64; 2])>>() == 112);
    assert!(size_of::<[String; 6]>() == 144);
    assert!(size_of::<Checked>() == 32 && size_of::<Group>() == 32);
};

unsafe extern "Rust" {
    fn prepare_second<'a>(ctx: &u64, g: Group<'a>) -> Checked<'a>;
}
#[unsafe(no_mangle)]
pub fn second<'a>(ctx: &u64, v: Vec<Group<'a>>) -> Vec<Checked<'a>> {
    Driver(v.into_par_iter().map(|g| unsafe { prepare_second(ctx, g) })).collect()
}
