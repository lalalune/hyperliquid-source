//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
mod request;
mod weight;

use futures_util::future::SelectOk;
use request::Request;
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::task::{Context, Poll};

type Race = SelectOk<Pin<Box<Request>>>;

#[inline(never)]
pub fn users() {
    types::users();
    request::users();
    weight::users();
    black_box(<Race as Future>::poll as fn(Pin<&mut Race>, &mut Context<'_>) -> Poll<<Race as Future>::Output>);
    black_box(<Pin<Box<Request>> as Future>::poll as fn(Pin<&mut Pin<Box<Request>>>, &mut Context<'_>) -> _);
    black_box(futures_util::future::select_ok::<Vec<Pin<Box<Request>>>> as fn(_) -> _);
}
