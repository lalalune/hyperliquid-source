//! RE-001 3906 probe (MIT): vec::IntoIter drop over 48-byte groups of 352-byte transaction rows.
//! Layout stand-ins: a 24-byte key, a Vec of rows with 16 plain bytes, then a 336-byte part whose drop stays out
//! of line (rethp TransactionSigned in node 115). Only sizes, offsets and the out-of-line call are evidenced.
use std::hint::black_box;
/// 336 bytes with a drop that stays out of line.
pub struct Inner(pub [u64; 42]);
impl Drop for Inner {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.0);
    }
}
#[repr(C)]
pub struct Row {
    pub head: [u64; 2],
    pub inner: Inner,
}
pub type Item = ([u64; 3], Vec<Row>);

#[unsafe(no_mangle)]
pub fn drop_iter_a(a: std::vec::IntoIter<Item>, b: std::vec::IntoIter<Item>) {
    drop(a);
    drop(b);
}
#[unsafe(no_mangle)]
pub fn drop_iter_b(a: Vec<Item>) -> usize {
    let mut n = 0;
    for x in a.into_iter() {
        if x.1.len() > 3 { break; }
        n += x.1.len();
    }
    n
}
pub fn use_base() -> std::time::Duration {
    base::duration_from_seconds(1.0)
}
