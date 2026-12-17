#![forbid(unsafe_code)]
//! Stand-ins for the callees of the meta refresh loop (not compared).
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

pub type BoxFuture<'a, R> = Pin<Box<dyn Future<Output = R> + Send + 'a>>;

pub struct Meta {
    pub a: String,
    pub b: String,
    pub c: String,
    pub d: Tail,
}

pub struct Api {
    pub words: [u64; 4],
}

pub trait Compute {
    fn compute<'a>(&'a self, ctx: &'a str) -> BoxFuture<'a, Meta>;
}

impl Compute for Arc<Api> {
    fn compute<'a>(&'a self, ctx: &'a str) -> BoxFuture<'a, Meta> {
        Box::pin(async move {
            let __self = self;
            let ctx = ctx;
            black_box((__self, ctx));
            Meta { a: String::new(), b: String::new(), c: String::new(), d: Tail(0) }
        })
    }
}

pub async fn sleep_seconds(seconds: f64) {
    match &seconds {
        0.0 => (),
        delay => wait(*delay).await,
    }
}

async fn wait<D: Into<f64>>(seconds: D) {
    tokio::time::sleep(Duration::from_secs_f64(seconds.into())).await;
}

impl Drop for Api {
    fn drop(&mut self) {
        if black_box(self.words[0] == 7) {
            panic!("api");
        }
    }
}

pub struct Tail(pub u64);

impl Drop for Tail {
    fn drop(&mut self) {
        if black_box(self.0 == 7) {
            panic!("meta");
        }
    }
}
