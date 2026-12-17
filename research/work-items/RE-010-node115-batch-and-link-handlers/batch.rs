//! Batch request handler: clone the rows, refuse more than 10,000, run each row, return every result.
#![allow(dead_code)]
mod types;
use std::hint::black_box as b;
use types::*;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct State([u64; 64]);
#[derive(Clone)]
#[repr(C)]
pub struct Head([u64; 3]);
#[derive(Clone)]
#[repr(C)]
pub struct Body([u64; 7]);
#[derive(Clone)]
#[repr(C)]
pub struct Row { head: Head, body: Body }
#[repr(C)]
pub struct Batch { rows: Vec<Row>, flag: u8 }

types::unit!();

/// Stand-in for the row handler, which is outside this comparison. It may unwind.
#[inline(never)]
pub fn row(s: &mut State, u: User, head: Head, body: Body, flag: u8) -> Check {
    if b(false) {
        panic!();
    }
    b((s, &u, &head, &body, flag));
    b(Ok(()))
}

mod copying {
    use super::*;
    types::unit!();
    #[cfg(direct)]
    pub fn copy(v: &Vec<Row>) -> Vec<Row> { v[..v.len()].to_vec() }
    #[cfg(not(direct))]
    pub fn copy(v: &Vec<Row>) -> Vec<Row> { v.clone() }
}
mod limits {
    use super::*;
    types::unit!();
    pub trait Count { fn count(&self) -> usize; }
    impl<T> Count for Vec<T> {
        #[inline]
        fn count(&self) -> usize { self.len() }
    }
    /// Gives the rows back. Refused rows leave their three words in the error's unused bytes.
    pub fn within<T: Count>(rows: T) -> Result<T, Error> {
        if rows.count() > 10_000 {
            return Err(Error::TooMany);
        }
        Ok(rows)
    }
}
mod consume {
    use super::*;
    types::unit!();
    pub fn run(s: &mut State, u: &User, rows: Vec<Row>, flag: u8) -> Vec<Check> {
        rows.into_iter().map(|Row { head, body }| row(s, *u, head, body, flag)).collect()
    }
}

pub fn batch(v: &Batch, u: &User, s: &mut State) -> Reply {
    let rows = limits::within(copying::copy(&v.rows))?;
    let results = consume::run(s, u, rows, v.flag);
    Ok(Resp::Rows(results))
}

fn main() {
    b(batch as *const ());
    unit();
    copying::unit();
    limits::unit();
    consume::unit();
}
