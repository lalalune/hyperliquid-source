#![allow(dead_code, unused_imports)]
use axum::{body::Body, extract::{ConnectInfo, Json, State}, http::{HeaderMap, Request, StatusCode}, response::{IntoResponse, Response}, routing::{get, post}, Router};
use std::{hint::black_box as bb, net::SocketAddr, sync::Arc};
extern crate hl_srv;
type BF<T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send>>;
type S = Arc<std::sync::Mutex<u64>>;
