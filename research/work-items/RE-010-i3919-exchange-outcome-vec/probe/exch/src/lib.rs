//! MIT static comparison for the outcome conversion in node #115.
extern crate base;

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
pub fn outcomes(it: Rows, ctx: &u64) -> Result<Collected, E> {
    it.map(move |row| {
        let (key, Value(n, text)) = transform(ctx, row)?;
        Ok((key, Value(n, text)))
    })
    .collect()
}

pub struct Collected(pub Vec<Row>);
impl FromIterator<Row> for Collected {
    #[inline(always)]
    fn from_iter<I: IntoIterator<Item = Row>>(it: I) -> Self {
        collect_rows(it.into_iter())
    }
}
#[inline(never)]
fn collect_rows<I: Iterator<Item = Row>>(mut it: I) -> Collected {
    let mut v = {
        let first = match it.next() {
            None => return Collected(Vec::new()),
            Some(x) => x,
        };
        let mut temp: Vec<Row> = Vec::with_capacity(4);
        // Slot zero is allocated. Publish its length after writing.
        unsafe {
            temp.as_mut_ptr().write(first);
            temp.set_len(1);
        }
        temp
    };
    let mut tail = it;
    while let Some(x) = tail.next() {
        let len = v.len();
        if len == v.capacity() {
            v.reserve(1);
        }
        // After reserving, capacity exceeds len. Publish only the initialized row.
        unsafe {
            v.as_mut_ptr().add(len).write(x);
            v.set_len(len + 1);
        }
    }
    Collected(v)
}
