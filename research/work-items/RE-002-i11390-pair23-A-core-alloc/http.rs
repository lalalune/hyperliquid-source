// SPDX-License-Identifier: MIT
use hyper::{client::HttpConnector, service::Service, Uri};

fn start(connector: &mut HttpConnector, uri: Uri) -> <HttpConnector as Service<Uri>>::Future {
    connector.call(uri)
}

fn main() {
    std::hint::black_box(start as fn(_, _) -> _);
    std::hint::black_box(make as fn(_) -> _);
}
