#![allow(dead_code, unused_imports)]
use hyper::{Body, Client, Request, Uri, client::HttpConnector, service::Service};
use std::hint::black_box as bb;
type Tls = hyper_tls::HttpsConnector<HttpConnector>;
type HC = Client<Tls, Body>;
type PC = Client<HttpConnector, Body>;
type BF<T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send>>;
