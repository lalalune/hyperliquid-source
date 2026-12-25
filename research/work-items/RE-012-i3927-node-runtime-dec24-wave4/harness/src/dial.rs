//! 0x2abdf30 / 0x2ca1ca0 (1,270 B): drop glue of an async fn future with four suspend points (state +0x9f8). It waits,
//! awaits the wave 2 `open` future, waits again, and then awaits a large future that takes over most of its locals.
//! The first wait sits inside the initialiser of `stream`: state 3 enters the shared cleanup where the drop flag of
//! `stream` is cleared, after the test of that flag.
use std::hint::black_box;
use std::sync::Arc;
use std::time::Duration;
use crate::opaque::*;
use crate::open::{Table, Tables};
use dep::*;
/// Shape of tokio's PollEvented: its own drop, then the descriptor, then the registration.
pub struct Stream { io: Option<std::os::fd::OwnedFd>, reg: Opq<131, 3> }
impl Drop for Stream {
    #[inline(never)]
    fn drop(&mut self) { black_box(self); may_panic(); }
}
async fn wait_in(k: [u64; 10]) { black_box(k); opq::<132, 0x27>().await; }
async fn wait() { let a: u32 = black_box(0); let b: u8 = black_box(0); wait_in([0; 10]).await; black_box((a, b)); }
pub struct Peer { k: &'static u8, a: Arc<P8>, name: String }
#[inline(never)]
fn serve(a: Option<Tables>, b: Opq<136, 15>, c: Arc<P7>, d: Stream, e: String, f: String, g: Option<String>, h: Arc<P4>) -> Opq<137, 0x1fb> { black_box((a, b, c, d, e, f, g, h)); opq() }
#[inline(never)]
fn sink<T>(t: T) { black_box(t); may_panic(); }
pub async fn outer(s: Option<String>, k: (Duration, [u64; 3])) {
    let w: [u64; 2] = black_box([0; 2]);
    let a90: Arc<P4> = black_box(Arc::new(P4([0; 5])));
    let stream = { wait().await; black_box(Stream { io: None, reg: opq() }) };
    let c: u64 = black_box(0);
    crate::open::outer(s.clone(), k, a90.clone(), 0, 0).await;
    let m0: String = black_box(String::new());
    let big = opq::<133, 0x103>();
    let v4: String = black_box(String::new());
    let v5: String = black_box(String::new());
    let v6: String = black_box(String::new());
    let v7: String = black_box(String::new());
    let v8: String = black_box(String::new());
    let v9: String = black_box(String::new());
    let rx = opq::<134, 4>();
    let guard = opq::<136, 15>();
    let a970: Arc<P7> = black_box(Arc::new(P7([0; 8])));
    let tables: Option<Tables> = black_box(None);
    let n: u64 = black_box(0);
    let y: u8 = black_box(0);
    let z: u8 = black_box(0);
    may_panic();
    sink((m0, v4, v5, v6, v7, v8, v9));
    let t: Option<Peer> = black_box(None);
    { let x: u64 = black_box(0); wait().await; black_box(x); }
    sink(t);
    let q1: String = black_box(String::new());
    let q2: String = black_box(String::new());
    let x: u64 = black_box(0);
    let pair = opq::<135, 5>();
    may_panic();
    serve(tables, guard, a970, stream, q1, q2, s, a90).await;
    black_box((&w, &big, &rx, &pair, x, n, c, y, z, k));
}
pub fn keep() -> usize { pin::<Peer>() ^ pin::<Stream>() ^ glue2(outer) }
