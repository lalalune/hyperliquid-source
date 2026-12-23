#![forbid(unsafe_code)]
use axum::{Router, Server};
use std::{hint::black_box, net::SocketAddr, future::Future, pin::Pin};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type S=Pin<Box<dyn Future<Output=Result<(),hyper::Error>>+Send>>;
pub fn serve(address:SocketAddr, router:Router) -> S {
 Box::pin(Server::bind(&address).serve(router.into_make_service_with_connect_info::<SocketAddr>()))
}
pub fn plain(address:SocketAddr, router:Router) -> S {
 Box::pin(Server::bind(&address).serve(router.into_make_service()))
}
fn main(){
 black_box(serve as fn(_,_) -> _);
 black_box(drop::<hyper::body::Sender> as fn(_));
}
