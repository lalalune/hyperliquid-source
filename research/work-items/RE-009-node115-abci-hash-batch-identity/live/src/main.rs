#![forbid(unsafe_code)]
//! Compile-only batch boundary. The two payloads exercise owned cleanup.
//! No claim about the native payload variants or per-action key algorithm.
use rayon::prelude::*;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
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
struct Context {
    project: fn(&[u8; 32]) -> [u8; 32],
}
const _: () = assert!(size_of::<Output>() == 144 && std::mem::offset_of!(Output, item) == 32);
type Batch = Vec<[u8; 32]>;
type Group<'a> = (&'a Batch, Vec<Input>);
type Prepared<'a> = (&'a Batch, Vec<Output>);
use rayon::iter::plumbing::{Producer, ProducerCallback};

struct Inspect<'c>(&'c Context);
impl<'a> ProducerCallback<Group<'a>> for Inspect<'_> {
    type Output = ();
    fn callback<P: Producer<Item = Group<'a>>>(self, producer: P) {
        let ctx = self.0;
        let f = |group: Group<'a>| {
            let ctx = ctx;
            let (actions, rows) = group;
            assert_eq!(actions.len(), rows.len());
            let output = actions
                .par_iter()
                .zip(rows)
                .map(move |(a, item)| {
                    let key = (ctx.project)(a);
                    Output { key, item }
                })
                .collect();
            (actions, output)
        };

        let mut iter = producer.into_iter().map(f);
        black_box(advance(black_box(&mut iter)));
    }
}
#[inline(never)]
fn advance<'a, I: Iterator<Item = Prepared<'a>>>(iter: &mut I) -> Option<Prepared<'a>> {
    iter.next()
}
fn main() {
    let groups: Vec<Group> = black_box(Vec::new());
    groups.into_par_iter().with_producer(Inspect(&Context {
        project: |key| *key,
    }));
}
