// MIT. Static layout probe. Saved and Tracked model unknown storage.
use net_utils::tcp::{asynchronous::Stream, client::Client};
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::{Duration, Instant},
};
fn keep<T>(f: T) {
    black_box(std::ptr::drop_in_place::<T> as unsafe fn(_));
    std::mem::forget(f)
}
#[repr(C)]
struct Saved<F, const N: usize>(F, [u8; N]);
impl<F: Future, const N: usize> Future for Saved<F, N> {
    type Output = F::Output;
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Pending
    }
}
async fn measured<T: Future>(f: T, t: f64, label: &str, b: bool) {
    let start = Instant::now();
    let _ = tokio::time::timeout(Duration::from_secs_f64(t), f).await;
    black_box((start, t, label, b));
}
async fn transfer<T: Future>(f: T, t: f64, label: &str) {
    measured(f, t, label, true).await;
}
async fn read(s: &mut Stream, limit: u64, t: f64, mode: bool) {
    transfer(s.read_bytes(false, "", limit, |_| {}), t, &String::new()).await;
    black_box((s, limit, mode));
}
async fn receive(s: &mut Stream, limit: u64, t: f64) {
    Saved(read(s, limit, t, true), [0; 8]).await;
}
async fn send(c: &mut Client) {
    let v = Vec::<u8>::new();
    Saved(c.write(&v, 2.), [0; 16]).await.ok();
}
type Get = fn(&mut Client) -> Option<&mut Stream>;
fn inner(c: &mut Client, get: Get) -> impl Future<Output = ()> + '_ {
    async move {
        let _ = c.connect(2.).await;
        send(c).await;
        if let Some(s) = get(c) {
            receive(s, 40000000, 6.).await;
        }
    }
}
async fn middle(x: [u64; 22]) {
    let mut c = Client::new("0.0.0.0:0".parse().unwrap(), String::new());
    let k = [x[0] as u8; 4];
    Saved(inner(&mut c, |_| None), [0; 80]).await;
    black_box(k);
}
async fn request(x: [u64; 5]) {
    Saved(middle([x[0]; 22]), [0; 40]).await;
}
fn main() {
    keep(rpc([1; 14]));
    queues(rpc([2; 14]));
    black_box(std::ptr::drop_in_place::<Client> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Option<Stream>> as unsafe fn(_));
    keep(request([0; 5]));
    keep((
        request([1; 5]),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
    ));
}
async fn wait<F: Future<Output = ()>>(f: F, x: u64, _y: u64, b: bool) {
    let _ = tokio::time::timeout(Duration::from_secs(x), f).await;
    black_box(b);
}
async fn wrap<F: Future<Output = ()>>(f: F, x: [u64; 7]) {
    wait(f, x[0], x[1], true).await;
}
async fn rpc(x: [u64; 14]) {
    Tracked(wrap(request([x[0]; 5]), [x[1]; 7]), [0; 5]).await;
}
#[repr(C)]
struct Tracked<F>(F, [u64; 5]);
impl<F: Future<Output = ()>> Future for Tracked<F> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}
fn queues<T>(x: T) {
    black_box(std::ptr::drop_in_place::<(String, Vec<Box<T>>, String)> as unsafe fn(_));
    std::mem::forget(x);
    black_box(std::ptr::drop_in_place::<(Vec<Box<T>>, String)> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Vec<Box<T>>> as unsafe fn(_));
}
