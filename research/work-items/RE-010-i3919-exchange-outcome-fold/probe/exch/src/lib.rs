//! MIT static comparison for the outcome conversion in node #115.
use base::l1x::L1Map;

use std::mem::ManuallyDrop;

// Layout stand-in with a separate out-of-line destructor.
#[repr(u16)]
pub enum E {
    Owned(ManuallyDrop<(u64, f64, String)>),
    Wide([u128; 6]) = 417,
}
unsafe extern "Rust" {
    fn discard(error: &mut E);
}
impl Drop for E {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { discard(self) }
    }
}

// Only the state size and captured context are constrained by this fold.
pub enum Rows {
    A([u64; 8]),
    B([u64; 8]),
}
#[repr(C)]
pub struct Value(f64, String);
type Row = (u64, Value);
unsafe extern "Rust" {
    fn row_next(it: &mut Rows) -> Option<&'static [u8; 152]>;
    fn convert(ctx: &u64, row: &[u8; 152]) -> Result<Row, E>;
}
impl Iterator for Rows {
    type Item = &'static [u8; 152];
    #[inline(never)]
    fn next(&mut self) -> Option<Self::Item> {
        unsafe { row_next(self) }
    }
}
#[inline(never)]
fn transform(ctx: &u64, row: &[u8; 152]) -> Result<Row, E> {
    unsafe { convert(ctx, row) }
}
const _: () = assert!(size_of::<E>() == 112 && size_of::<Rows>() == 72 && size_of::<Row>() == 40);
#[unsafe(no_mangle)]
pub fn outcomes(it: Rows, ctx: &u64) -> Result<L1Map<u64, Value>, E> {
    it.map(move |row| {
        let (key, Value(n, text)) = transform(ctx, row)?;
        Ok((key, Value(n, text)))
    })
    .collect()
}
