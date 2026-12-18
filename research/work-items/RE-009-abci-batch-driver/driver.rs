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
        std::hint::black_box(drive::<I, C> as fn(I, C) -> C::Result)(self.0, consumer)
    }
    fn opt_len(&self) -> Option<usize> {
        self.0.opt_len()
    }
}
#[repr(u16, align(16))]
pub enum Status {
    Message {
        inline_key: [u8; 20],
        descriptor: [u8; 20],
        digest: [u8; 32],
        detail: Vec<u8>,
    } = 0,
    Nested {
        detail: Vec<Status>,
    } = 0x1a1,
}
type Input = Option<Status>;
const _: () = assert!(size_of::<Input>() == 112);
#[repr(C, align(16))]
pub struct Output {
    pub key: [u8; 32],
    pub item: Input,
}
type Group<'a> = (&'a Vec<[u8; 32]>, Vec<Input>);
type Checked<'a> = (&'a u64, Vec<Output>);
unsafe extern "Rust" {
    fn prepare<'a>(ctx: &u64, g: Group<'a>) -> Checked<'a>;
}
#[unsafe(no_mangle)]
pub fn collect<'a>(ctx: &u64, v: Vec<Group<'a>>) -> Vec<Checked<'a>> {
    Driver(Groups(v).map(|g| unsafe { prepare(ctx, g) })).collect()
}

#[inline(never)]
fn drive<I: ParallelIterator, C: UnindexedConsumer<I::Item>>(i: I, c: C) -> C::Result {
    i.drive_unindexed(c)
}
const _: () = {
    assert!(size_of::<Input>() == 112);
    assert!(size_of::<Output>() == 144);
    assert!(size_of::<Checked>() == 32 && size_of::<Group>() == 32);
};

unsafe extern "Rust" {
    fn prepare_second<'a>(ctx: &u64, g: Group<'a>) -> Checked<'a>;
}
#[unsafe(no_mangle)]
pub fn second<'a>(ctx: &u64, v: Vec<Group<'a>>) -> Vec<Checked<'a>> {
    Driver(Groups(v).map(|g| unsafe { prepare_second(ctx, g) })).collect()
}

#[unsafe(no_mangle)]
pub fn release() -> unsafe fn(*mut Vec<Input>) {
    std::ptr::drop_in_place::<Vec<Input>>
}
#[unsafe(no_mangle)]
pub fn release2() -> unsafe fn(*mut Vec<Group<'static>>) {
    std::ptr::drop_in_place::<Vec<Group<'static>>>
}

use rayon::iter::plumbing::{Producer, ProducerCallback, bridge_producer_consumer};
struct Groups<'a>(Vec<Group<'a>>);
struct Join<C> {
    len: usize,
    consumer: C,
}
impl<'a, C: UnindexedConsumer<Group<'a>>> ProducerCallback<Group<'a>> for Join<C> {
    type Output = C::Result;
    #[inline(always)]
    fn callback<P: Producer<Item = Group<'a>>>(self, p: P) -> Self::Output {
        bridge_producer_consumer(self.len, p, self.consumer)
    }
}
impl<'a> ParallelIterator for Groups<'a> {
    type Item = Group<'a>;
    #[inline(always)]
    fn drive_unindexed<C: UnindexedConsumer<Group<'a>>>(self, c: C) -> C::Result {
        let v = self.0;
        let len = v.len();
        let j = Join { len, consumer: c };
        v.into_par_iter().with_producer(j)
    }
    fn opt_len(&self) -> Option<usize> {
        Some(self.0.len())
    }
}
