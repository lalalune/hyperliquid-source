#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box;
use hyper::{client::HttpConnector, service::Service, Uri};

#[inline(never)]
fn closure(c: &mut HttpConnector, uri: Uri) {
    let future = c.call(uri);
    drop(black_box(future));
}

fn main() {
    black_box(closure as fn(_, _));
    black_box(HttpConnector::enforce_http as fn(&mut HttpConnector, bool));
    black_box(HttpConnector::set_nodelay as fn(&mut HttpConnector, bool));
    black_box(HttpConnector::set_connect_timeout as fn(&mut HttpConnector, _));
    black_box(HttpConnector::set_url_to_socket_addr as fn(&mut HttpConnector, _));
}
