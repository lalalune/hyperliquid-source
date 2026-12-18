//! MIT. Static node #115 child registration iterator.
extern crate base;
use std::mem::MaybeUninit;
#[repr(C, align(16))]
pub struct Excess(MaybeUninit<usize>, usize);
#[repr(u16)]
pub enum Error {
    Other = 0,
    TooLong(Excess) = 0x158,
    Wide([u128; 6]) = 417,
}
unsafe extern "Rust" {
    fn discard(error: &mut Error);
}
impl Drop for Error {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { discard(self) }
    }
}
#[derive(Clone)]
pub struct Text(pub String);
#[derive(Clone)]
pub struct Pair(pub Text, pub Text);
unsafe extern "Rust" {
    fn apply(
        ctx: &mut u64,
        addr: [u8; 20],
        id: u64,
        row: Pair,
        labels: Pair,
        n: f64,
    ) -> Result<u64, Error>;
}
#[inline(never)]
fn register(
    ctx: &mut u64,
    addr: [u8; 20],
    id: u64,
    row: Pair,
    labels: Pair,
    n: f64,
) -> Result<u64, Error> {
    unsafe { apply(ctx, addr, id, row, labels, n) }
}
#[unsafe(no_mangle)]
pub fn children(
    rows: Vec<Pair>,
    ctx: &mut u64,
    addr: &[u8; 20],
    id: &u64,
    n: &f64,
) -> Result<Vec<u64>, Error> {
    rows.into_iter()
        .map(move |row| {
            register(
                ctx,
                *addr,
                *id,
                row,
                Pair(Text(YES.to_owned()), Text("No".to_owned())),
                *n,
            )
        })
        .collect()
}

static YES: &str = "Yes";
