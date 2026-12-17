//! Clean-room rebuild of two node #115 consensus future drop glues (MIT).
//! Names are placeholders: the drop glue only constrains layout, not identifiers.
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

/// Four plain words that occupy 0x18..0x38 of the inner future; the target drop glue
/// does not read them, so their real types are unknown.
pub struct Words {
    pub a: u64,
    pub b: u64,
    pub c: u64,
    pub d: u64,
}

/// Inner future: unresumed state owns a String at +0; suspend state 3 awaits a tokio
/// JoinHandle at +0x38; state tag at +0x40.
#[inline(never)]
pub async fn spawned_job(text: String, w: Words) -> u64 {
    tokio::spawn(async move { text.len() as u64 + w.a + w.b + w.c + w.d })
        .await
        .unwrap()
}

/// Outer future: owns nothing that needs dropping before its first poll; suspend state 3
/// holds spawned_job's future at +0x10; outer tag at +0x58.
#[inline(never)]
pub async fn spawned_job_outer(a: u64) -> u64 {
    spawned_job(format!("{a}"), Words { a, b: a, c: a, d: a }).await
}

fn main() {
    let inner = black_box(Box::pin(spawned_job(black_box(String::from("x")), black_box(Words { a: 1, b: 2, c: 3, d: 4 }))));
    drop(inner);
    let outer = black_box(Box::pin(spawned_job_outer(black_box(1))));
    drop(outer);
}
