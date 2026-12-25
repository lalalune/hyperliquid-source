//! Driver for the ExchangeMisc MessagePack field writer. Only built, never run.
use ctx::*;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    println!("{:x?}", offsets());
    let e: &Exchange = black_box(leak_none());
    let _ = black_box(named::w(e));
    let _ = black_box(compact::w(e));
    let o: &Other = black_box(leak_none2());
    let _ = black_box(named::w(o));
    let _ = black_box(compact::w(o));
    let u: &OracleUpdates = black_box(leak_none3());
    let _ = black_box(named::w(u));
    let _ = black_box(compact::w(u));
    let p: &Opts = black_box(leak_none4());
    let _ = black_box(named::w(p));
    let _ = black_box(compact::w(p));
}
#[inline(never)]
fn leak_none3() -> &'static OracleUpdates { Box::leak(black_box(None::<Box<OracleUpdates>>).unwrap()) }
#[inline(never)]
fn leak_none4() -> &'static Opts { Box::leak(black_box(None::<Box<Opts>>).unwrap()) }

#[inline(never)]
fn leak_none() -> &'static Exchange { Box::leak(black_box(None::<Box<Exchange>>).unwrap()) }
#[inline(never)]
fn leak_none2() -> &'static Other { Box::leak(black_box(None::<Box<Other>>).unwrap()) }
