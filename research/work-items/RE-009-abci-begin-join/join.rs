use rayon::iter::plumbing::{Consumer, Folder, Reducer, UnindexedConsumer};
use rayon::prelude::*;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Entry([u64; 36]);
pub struct Context;
unsafe extern "Rust" {
    fn apply(ctx: &mut &Context, e: &mut Entry);
}
#[inline(never)]
pub fn visit(ctx: &mut &Context, e: &mut Entry) {
    unsafe { apply(ctx, e) }
}
#[derive(Clone, Copy)]
struct Traverse<'a>(&'a Context);
struct Unit;
impl Reducer<()> for Unit {
    fn reduce(self, _: (), _: ()) {}
}
impl<'x, 'a> Consumer<&'x mut Entry> for Traverse<'a> {
    type Result = ();
    type Folder = Self;
    type Reducer = Unit;
    fn split_at(self, _: usize) -> (Self, Self, Unit) {
        (self, self, Unit)
    }
    fn into_folder(self) -> Self {
        self
    }
    fn full(&self) -> bool {
        false
    }
}
impl<'x, 'a> UnindexedConsumer<&'x mut Entry> for Traverse<'a> {
    fn split_off_left(&self) -> Self {
        *self
    }
    fn to_reducer(&self) -> Unit {
        Unit
    }
}
impl<'x, 'a> Folder<&'x mut Entry> for Traverse<'a> {
    type Result = ();
    fn consume(mut self, x: &'x mut Entry) -> Self {
        visit(&mut self.0, x);
        self
    }
    fn consume_iter<I: IntoIterator<Item = &'x mut Entry>>(self, it: I) -> Self {
        let mut cb = self.0;
        for e in it {
            visit(&mut cb, e)
        }
        self
    }
    fn full(&self) -> bool {
        false
    }
    fn complete(self) {}
}
#[unsafe(no_mangle)]
pub fn inner(entries: &mut [Entry]) {
    entries.par_iter_mut().drive_unindexed(Traverse(&Context))
}
