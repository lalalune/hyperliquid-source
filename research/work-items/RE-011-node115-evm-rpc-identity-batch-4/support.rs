#![forbid(unsafe_code)]
//! ABI models for callees outside the compared registration and callback bodies.
#![allow(dead_code)]
use std::hint::black_box;
use std::sync::Arc;
pub struct Server(pub String);
impl Drop for Server {
    fn drop(&mut self) {
        if black_box(false) {
            panic!()
        }
    }
}
pub struct Table(pub [u64; 2]);
impl Drop for Table {
    fn drop(&mut self) {
        if black_box(false) {
            panic!()
        }
    }
}
pub enum Error {
    A(String),
    B(String),
    C(String),
}
pub enum Callback {
    Sync(Arc<dyn Fn()>),
    Async(Arc<Endpoint>),
}
#[inline(never)]
pub fn insert(table: &mut Table, name: &'static str, cb: Callback) -> Result<(), Error> {
    black_box((table, name, cb));
    if black_box(false) {
        panic!()
    }
    black_box(Ok(()))
}
pub fn release(s: Arc<Server>) {
    drop(s)
}
use std::{borrow::Cow, future::Future, pin::Pin};
pub enum Id {
    Null,
    Number(u64),
    Text(Cow<'static, str>),
}
pub type Params = Option<Cow<'static, str>>;
#[derive(Clone)]
pub struct Map([u64; 4]);
impl Drop for Map {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!()
        }
        black_box(self);
    }
}
pub type Extensions = Option<Box<Map>>;
pub type Response = Pin<Box<dyn Future<Output = usize>>>;
pub type Endpoint = dyn Fn(Id, Params, u32, usize, Extensions) -> Response;
