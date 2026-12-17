//! Batch cancel wrappers: clone the rows, pass them on, return the statuses as reply 1.
#![allow(dead_code)]
use std::collections::BTreeMap;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type User = [u8; 20];
/// 112 bytes.
#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Texts(Vec<String>) = 1,
    Table(BTreeMap<u64, String>) = 2,
    Boxed(Box<String>, String) = 3,
    Last = 0x1a1,
}
type Statuses = Vec<[u64; 4]>;
#[repr(u8)]
pub enum Resp { Wide([u128; 7]) = 0, Statuses(Statuses) = 1, Done = 0xe }

/// 16-byte rows for cancel, 20-byte rows for cancel by client id.
#[derive(Clone, Copy)]
pub struct ById { asset: u32, order: u64 }
#[derive(Clone, Copy)]
pub struct ByClient { asset: u32, client: [u32; 4] }

#[derive(Clone)]
#[repr(C)]
pub struct Batch<R: Copy> { rows: Vec<R>, flag: bool }

// Outside this comparison.
#[inline(never)]
fn inner<R: Copy>(s: &mut u64, u: &User, v: Batch<R>) -> Result<Statuses, Error> {
    black_box((s, u, &v.rows, &v.flag));
    black_box(Ok(Vec::new()))
}

/// In its own codegen unit. The slice keeps the length bound, so no overflow check remains.
mod rows {
    pub fn copy<R: Copy>(rows: &Vec<R>) -> Vec<R> {
        rows[..rows.len()].to_vec()
    }
}

#[inline(never)]
pub fn cancel_direct<R: Copy>(v: &Batch<R>, user: &User, s: &mut u64) -> Result<Resp, Error> {
    let statuses = inner(s, user, Batch { rows: rows::copy(&v.rows), flag: v.flag })?;
    Ok(Resp::Statuses(statuses))
}

/// The timed and recording routers use a plain clone, which checks the size for overflow.
#[inline(never)]
pub fn cancel_timed<R: Copy>(v: &Batch<R>, user: &User, s: &mut u64) -> Result<Resp, Error> {
    let statuses = inner(s, user, v.clone())?;
    Ok(Resp::Statuses(statuses))
}

fn main() {
    black_box((cancel_direct::<ById> as *const (), cancel_direct::<ByClient> as *const ()));
    black_box((cancel_timed::<ById> as *const (), cancel_timed::<ByClient> as *const ()));
}
