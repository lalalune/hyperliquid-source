//! 0x2ac0140 / 0x2ca3cd0 (181 B): drop glue of an async fn future (state +0xa0) that owns a path-like
//! String and awaits a file operation run on the blocking pool. The operation future (state +0x98) awaits
//! a third future (state +0x90) that holds either the closure (a second String at +0x48) or the tokio
//! JoinHandle at +0x88.
use std::hint::black_box;
use crate::join_handle::spawn;
use crate::opaque::*;
async fn asyncify(s: String, m: [u64; 5]) { spawn((s, m)).await; }
async fn op(p: &str) { asyncify(p.to_owned(), black_box([0; 5])).await; }
pub async fn outer(p: String, k: u64) {
    black_box(k);
    op(&p).await;
}
pub fn keep() -> usize { glue2(outer) }
