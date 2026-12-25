//! Async model of the node's Slack alert sender. Only the drop glue of its futures is compared with node #115.
use anyhow::{Result, anyhow};
use serde_json::{Value, json};
use std::{
    future::Future,
    hint::black_box as bb,
    mem::ManuallyDrop,
    pin::Pin,
    time::{Duration, Instant},
};
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub type Resp = Pin<Box<dyn Future<Output = Result<u64>> + Send>>;

pub async fn timeout<T>(f: impl Future<Output = T>, t: f64, name: &str) -> Result<T> {
    timed(f, t, name, false).await
}
pub async fn timed<T>(f: impl Future<Output = T>, t: f64, name: &str, log: bool) -> Result<T> {
    let now = Instant::now();
    let val = match tokio::time::timeout(Duration::from_secs_f64(t), f).await {
        Ok(v) => v,
        Err(e) => return Err(anyhow!("lu::timeout {name}: {e}")),
    };
    let _timing = ({ now }.elapsed(), log, t);
    Ok(val)
}
/// Stand-ins for the hyper types: the target's sizes, and one out-of-line drop for the client.
pub struct Http(Box<u64>);
pub struct Tls(Vec<u64>, u64);
pub struct Client(#[allow(dead_code)] ManuallyDrop<(Http, Tls)>, [u64; 18]);
impl Drop for Client {
    #[inline(never)]
    fn drop(&mut self) {
        bb(self.1[0]);
    }
}
impl Http {
    #[inline(never)]
    pub fn set(&mut self) {
        *self.0 = bb(1)
    }
}
impl Tls {
    #[inline(never)]
    pub fn set(&mut self) {
        self.1 = bb(1)
    }
}
impl Client {
    #[inline(never)]
    pub fn new(h: Http, t: Tls) -> Self {
        bb(Client(ManuallyDrop::new((h, t)), [7; 18]))
    }
    #[inline(never)]
    pub fn request(&self, s: String) -> Resp {
        bb(Box::pin(async move { Ok(s.len() as u64) }))
    }
}
#[inline(never)]
pub fn http() -> Http {
    bb(Http(Box::new(3)))
}
#[inline(never)]
pub fn tls() -> Tls {
    bb(Tls(vec![3], 4))
}
#[inline(never)]
pub fn value(a: &str) -> Value {
    bb(json!({"channel": a, "blocks": [{"type": "section", "text": {"text": a}}]}))
}
#[inline(never)]
pub fn text(a: &Value) -> String {
    serde_json::to_string(a).unwrap()
}

pub async fn post(token: &&String, text: &String, client: &Client) -> Result<()> {
    let _resp = timeout(
        client.request(String::clone(bb(text)) + bb(token)),
        10.0,
        "slack alert request",
    )
    .await??;
    Ok(())
}
pub async fn sleep(secs: f64) {
    if secs != 0.0 {
        sleep_inner(secs).await
    }
    #[cfg(not(feature = "short-lived-delay"))]
    let _done = secs;
}
pub async fn sleep_inner(secs: f64) {
    tokio::time::sleep(Duration::from_secs_f64(secs)).await
}
pub async fn sleep_retry<T, F: Future<Output = Result<T>>>(
    name: &str,
    mut f: impl FnMut() -> F,
    delays: Vec<f64>,
) -> Result<T> {
    let mut last = match f().await {
        Ok(v) => return Ok(v),
        Err(e) => e,
    };
    for &d in &delays {
        sleep(d).await;
        match f().await {
            Ok(v) => return Ok(v),
            Err(e) => last = e,
        }
        #[cfg(not(feature = "short-lived-delay"))]
        let _slept = d;
    }
    Err(anyhow!("{name} {delays:?} {last}"))
}
pub async fn alert(channel: String, message: String) -> Result<()> {
    let token = &message;
    let mut h = http();
    h.set();
    let mut t = tls();
    t.set();
    let client = Client::new(h, t);
    let key = bb(channel.clone());
    let payload = value(&key);
    let body = text(&payload);
    sleep_retry(
        "slack alert",
        || post(&token, &body, &client),
        vec![1.0, 2.0, 4.0, 8.0],
    )
    .await
}
/// The future dropped by 0x1588cf0: both strings move into `alert`.
pub async fn send(channel: String, message: String) -> Result<()> {
    alert(channel, message).await
}
fn main() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let _ = bb(rt.block_on(alert(bb(String::new()), bb(String::new()))));
    let _ = bb(rt.block_on(tokio::time::timeout(
        Duration::from_secs(1),
        alert(bb(String::new()), bb(String::new())),
    )));
    let mut f = Box::pin(alert(bb(String::new()), bb(String::new())));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let _ = bb(f.as_mut().poll(&mut cx));
    drop(f);
    let mut g: Pin<Box<dyn Future<Output = Result<()>>>> =
        bb(Box::pin(send(bb(String::new()), bb(String::new()))));
    let _ = bb(g.as_mut().poll(&mut cx));
}
