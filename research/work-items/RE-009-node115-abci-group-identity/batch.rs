#![forbid(unsafe_code)]
//! RE-009. Exercise the owned row mapper with an opaque 360-byte action,
//! two owned payload variants and an injected per-action check.
#[path = "../../../src/node115-abci/src/actions/prepare.rs"]
#[allow(dead_code)]
mod row;
#[cfg(inspect)]
use rayon::iter::plumbing::{Producer, ProducerCallback};
use rayon::prelude::*;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(u16, align(16))]
#[cfg_attr(test, derive(Debug, Eq, PartialEq))]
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
type Action = [u64; 45];
type Output<'a> = row::CheckedAction<'a, Action, Status>;
struct Context {
    project: fn(&Action) -> Input,
}
const _: () = assert!(
    size_of::<Output>() == 144
        && std::mem::offset_of!(Output, status.error) == 32
        && std::mem::offset_of!(Output, status.index) == 16
        && size_of::<Action>() == 360
);
type Batch = Vec<Action>;
type Group<'a> = (&'a Batch, Vec<Input>);
type Prepared<'a> = (&'a Batch, Vec<Output<'a>>);
#[inline(always)]
fn prepare<'a>(ctx: &&&Context, group: Group<'a>) -> Prepared<'a> {
    let actions = group.0;
    let ctx = **ctx;
    let rows = group.1;
    assert_eq!(actions.len(), rows.len());
    let output = actions
        .par_iter()
        .zip(rows)
        .enumerate()
        .map(move |(index, (action, item))| Output::prepare(index, action, item, ctx.project))
        .collect();
    (actions, output)
}

#[cfg(inspect)]
struct Inspect<'c>(&'c Context);
#[cfg(inspect)]
impl<'a> ProducerCallback<Group<'a>> for Inspect<'_> {
    type Output = ();
    fn callback<P: Producer<Item = Group<'a>>>(self, producer: P) {
        let ctx = self.0;
        let f = |group| prepare(&&ctx, group);
        inspect(&f);
        let mut iter = producer.into_iter().map(f);
        next(&mut iter);
    }
}
#[cfg(inspect)]
fn inspect<'a, F: Fn(Group<'a>) -> Prepared<'a>>(_: &F) {
    #[inline(never)]
    fn call<'a, F: Fn(Group<'a>) -> Prepared<'a>>(f: &F, group: Group<'a>) -> Prepared<'a> {
        f(group)
    }
    black_box(call::<F> as fn(&F, Group<'a>) -> Prepared<'a>);
}
#[cfg(inspect)]
fn next<'a, I: Iterator<Item = Prepared<'a>>>(_: &mut I) {
    black_box(I::next as fn(&mut I) -> Option<Prepared<'a>>);
}
#[cfg(inspect)]
fn main() {
    let groups: Vec<Group> = Vec::new();
    groups
        .into_par_iter()
        .with_producer(Inspect(&Context { project: |_| None }));
}

#[cfg(outer)]
#[inline(never)]
fn groups<'a>(ctx: &Context, groups: Vec<Group<'a>>) -> Vec<Prepared<'a>> {
    groups
        .into_par_iter()
        .map(
            #[inline(never)]
            |group| prepare(&&ctx, group),
        )
        .collect()
}
#[cfg(outer)]
fn main() {
    black_box(groups as for<'a> fn(&Context, Vec<Group<'a>>) -> Vec<Prepared<'a>>);
}

#[test]
fn check_parallel_rows() {
    let ctx = Context {
        project: |a| {
            (a[0] % 3 == 1).then(|| Status::Message {
                inline_key: [0; 20],
                descriptor: [0; 20],
                digest: [0; 32],
                detail: vec![1],
            })
        },
    };
    let empty = vec![];
    let batch: Batch = (0..257).map(|i| [i; 45]).collect();
    let rows = || {
        (0..257)
            .map(|i| (i % 2 == 0).then(|| Status::Nested { detail: vec![] }))
            .collect()
    };
    let actual = groups(&ctx, vec![(&empty, vec![]), (&batch, rows())]);
    assert!(actual[0].1.is_empty() && std::ptr::eq(actual[0].0, &empty));
    assert!(std::ptr::eq(actual[1].0, &batch));
    let serial = row::prepare_action_group(&batch, rows(), ctx.project);
    assert_eq!(actual[1].1.len(), 257);
    for (i, (got, want)) in actual[1].1.iter().zip(serial.iter()).enumerate() {
        assert_eq!(got.status.index, i);
        assert!(std::ptr::eq(got.action, &batch[i]));
        assert_eq!(got.status, want.status);
    }
}

#[test]
fn both_length_mismatches_precede_check() {
    let ctx = Context {
        project: |_| panic!("premature check"),
    };
    for (left, right) in [(1, 2), (2, 1), (0, 1), (1, 0)] {
        let batch = vec![[0; 45]; left];
        let rows = (0..right).map(|_| None).collect();
        let err = std::panic::catch_unwind(|| {
            prepare(&&&ctx, (&batch, rows));
        })
        .unwrap_err();
        let text = err.downcast_ref::<String>().unwrap();
        assert!(
            text.contains(&format!("left: {left}")) && text.contains(&format!("right: {right}"))
        );
    }
}
