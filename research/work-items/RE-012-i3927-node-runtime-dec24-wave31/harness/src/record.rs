//! The matched function.
use crate::{content::*, shared::*};
use base::{lists::Lists, Kinds, NodeError, Tables};
use std::{hint::black_box, sync::Arc};

/// Writes a copy of the tables, ignores an error, and shares the tables under the name of `start`.
#[inline(never)]
pub fn record(start: Start, tables: Tables, kind: u8, dir: &u64) -> Record {
    let Start { height, name, sink, .. } = start;
    let hash = ignore(base::write(Kinds(kind), height, tables.clone(), dir), &start.hash);
    let shared = share(Content::Named(name, Payload::Tables(tables, *hash)), height);
    Record { sink, shared }
}
/// Drops the error by value, then hands on the second argument.
fn ignore<A>(r: Result<(), NodeError>, a: A) -> A {
    if let Err(e) = r {
        drop(e);
    }
    a
}
fn share(content: Content, height: u64) -> Arc<Shared> {
    Arc::new(Shared { content, height })
}
/// Second users in this unit.
pub fn more(e: NodeError, c: Content) {
    black_box((&e, &c));
}
pub fn show(l: Lists) {
    black_box(&l);
}
