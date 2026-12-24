//! From wave 2, 0x2abd370 / 0x2ca1210 (645 B), not claimed again here: drop glue of an async fn future (one suspend point) that owns three named tables
//! behind an Option, reference-counted values, one large value and an optional String. Three more Strings are gone
//! by the suspend point; only their drop flags are cleared.
use std::hint::black_box;
use std::sync::Arc;
use crate::opaque::*;
use dep::*;
pub struct Table { name: String, db: Arc<P3>, k: u64 }
pub struct Tables { a: Table, b: Table, c: Table }
/// Three words whose first one carries a capacity niche; nothing to drop.
type Words3 = std::mem::ManuallyDrop<String>;
async fn inner(k: Words3, a: Arc<P4>, z: bool, y: u8) {
    black_box((k, z, y));
    may_panic();
    drop(a);
    opq::<81, 0x259>().await;
    opq::<82, 0x221>().await;
}
pub async fn outer(s: Option<String>, k: (std::time::Duration, [u64; 3]), a: Arc<P4>, y: u8, z: u8) {
    black_box((k, y, z));
    let f3: String = black_box(String::new());
    let big = opq::<83, 0x16e>();
    let t: Option<Tables> = black_box(None);
    let f2: String = black_box(String::new());
    let a30: Arc<P5> = black_box(Arc::new(P5([0; 6])));
    let f1: String = black_box(String::new());
    let a38: Arc<P6> = black_box(Arc::new(P6([0; 7])));
    may_panic();
    drop(f1);
    drop(f2);
    drop(f3);
    drop(s);
    inner(black_box(std::mem::ManuallyDrop::new(String::new())), a, true, 0).await;
    black_box((&big, &t, &a30, &a38));
}
pub fn keep() -> usize { glue5(outer) }
