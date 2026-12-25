#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]

use bytes::{BufMut, Bytes, BytesMut};
use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use crossbeam_deque::{Injector, Stealer, Worker};
use futures_util::{SinkExt, StreamExt};
use primitive_types::{H160, H256, H512, U128, U256, U512};
use rayon::prelude::*;
use std::str::FromStr;
use std::time::Duration;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CU64<const N: usize>(pub [u64; N]);
impl<const N: usize> Default for CU64<N> { fn default() -> Self { Self([0; N]) } }

#[repr(C)]
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DU64<const N: usize>(pub [u64; N]);
impl<const N: usize> Default for DU64<N> { fn default() -> Self { Self([0; N]) } }
impl<const N: usize> Drop for DU64<N> {
    #[inline(never)]
    fn drop(&mut self) {
        core::hint::black_box(&self.0);
    }
}

#[inline(never)]
fn ex_primitive_types(buf: &[u8]) {
    let s = std::str::from_utf8(buf).unwrap_or("0x0");
    let u128v = U128::from_str(s).unwrap_or_else(|_| U128::from(buf.len() as u64));
    let u256v = U256::from_str(s).unwrap_or_else(|_| U256::from(buf.len() as u64));
    let u512v = U512::from_str(s).unwrap_or_else(|_| U512::from(buf.len() as u64));
    let h160v = H160::from_str(s).unwrap_or_default();
    let h256v = H256::from_str(s).unwrap_or_default();
    let h512v = H512::from_str(s).unwrap_or_default();

    let _ = core::hint::black_box((
        u256v.checked_add(U256::one()),
        u256v.checked_sub(U256::one()),
        u256v.checked_mul(U256::from(10u64)),
        u256v.checked_div(U256::from(3u64)),
        u256v.full_mul(u256v),
        u256v.div_mod(U256::from(7u64)),
        u256v.integer_sqrt(),
        u256v.overflowing_pow(U256::from(3u64)),
        u512v.div_mod(U512::from(11u64)),
        u128v.div_mod(U128::from(5u64)),
    ));
    let _ = core::hint::black_box(format!("{u128v} {u256v} {u256v:x} {u256v:X} {u512v} {h160v:?} {h256v:?} {h512v:?}"));
    let _ = core::hint::black_box(serde_json::to_string(&(u128v, u256v, u512v, h160v, h256v, h512v)));
    let _ = core::hint::black_box(serde_json::from_str::<U256>(s));
    let _ = core::hint::black_box(serde_json::from_str::<U128>(s));
    let _ = core::hint::black_box(serde_json::from_str::<U512>(s));
    let _ = core::hint::black_box(serde_json::from_str::<H160>(s));
    let _ = core::hint::black_box(serde_json::from_str::<H256>(s));
    let _ = core::hint::black_box(serde_json::from_str::<H512>(s));
    let _ = core::hint::black_box(rmp_serde::to_vec(&(u128v, u256v, u512v, h160v, h256v, h512v)));
    let _ = core::hint::black_box(rmp_serde::from_slice::<U256>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<U128>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<U512>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<H160>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<H256>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<H512>(buf));
}

#[inline(never)]
fn ex_chrono(buf: &[u8]) {
    let s = std::str::from_utf8(buf).unwrap_or("2026-01-01T00:00:00Z");
    let now = Utc::now();
    let _ = core::hint::black_box(now.to_rfc3339());
    let _ = core::hint::black_box(now.to_rfc2822());
    let _ = core::hint::black_box(now.format("%Y-%m-%d %H:%M:%S%.f %Z").to_string());
    let _ = core::hint::black_box(DateTime::parse_from_rfc3339(s));
    let _ = core::hint::black_box(DateTime::parse_from_rfc2822(s));
    let _ = core::hint::black_box(DateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S %z"));
    let _ = core::hint::black_box(NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S"));
    let _ = core::hint::black_box(NaiveDate::parse_from_str(s, "%Y-%m-%d"));
    let _ = core::hint::black_box(NaiveTime::parse_from_str(s, "%H:%M:%S"));
    let _ = core::hint::black_box(Utc.timestamp_opt(buf.len() as i64, 0));
    let _ = core::hint::black_box(Utc.timestamp_millis_opt(buf.len() as i64));
    let _ = core::hint::black_box(serde_json::from_str::<DateTime<Utc>>(s));
    let _ = core::hint::black_box(serde_json::to_string(&now));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DateTime<Utc>>(buf));
    let _ = core::hint::black_box(rmp_serde::to_vec(&now));
}

#[inline(never)]
fn ex_rayon_ty<T: Send + Sync + Default + Clone + Ord + 'static>(n: usize) {
    let mut v: Vec<T> = (0..n.min(8)).map(|_| T::default()).collect();
    let c1: Vec<T> = v.par_iter().cloned().collect();
    let c2: Vec<T> = c1.into_par_iter().filter(|_| core::hint::black_box(true)).collect();
    v.par_iter_mut().for_each(|x| { core::hint::black_box(x); });
    v.par_sort();
    v.par_sort_unstable();
    let sum: usize = v.par_chunks(2).map(|c| c.len()).sum();
    let (a, b) = rayon::join(|| core::hint::black_box(v.len()), || core::hint::black_box(c2.len()));
    rayon::scope(|s| {
        s.spawn(|_| { core::hint::black_box(sum); });
    });
    core::hint::black_box((v, c2, a, b));
}

#[inline(never)]
fn ex_deque_ty<T: Default + Send + 'static>(n: usize) {
    let w: Worker<T> = Worker::new_fifo();
    let w2: Worker<T> = Worker::new_lifo();
    let st: Stealer<T> = w.stealer();
    let inj: Injector<T> = Injector::new();
    for _ in 0..n.min(4) {
        w.push(T::default());
        w2.push(T::default());
        inj.push(T::default());
    }
    let _ = core::hint::black_box((w.pop(), w2.pop(), st.steal(), st.steal_batch(&w2), inj.steal(), inj.steal_batch_and_pop(&w)));
}

#[inline(never)]
fn ex_rayon(n: usize) {
    ex_rayon_ty::<u32>(n);
    ex_rayon_ty::<u64>(n);
    ex_rayon_ty::<u128>(n);
    ex_rayon_ty::<usize>(n);
    ex_rayon_ty::<String>(n);
    ex_rayon_ty::<Vec<u8>>(n);
    ex_rayon_ty::<CU64<2>>(n);
    ex_rayon_ty::<CU64<4>>(n);
    ex_rayon_ty::<CU64<8>>(n);
    ex_rayon_ty::<DU64<2>>(n);
    ex_rayon_ty::<DU64<4>>(n);
    ex_deque_ty::<u64>(n);
    ex_deque_ty::<usize>(n);
    ex_deque_ty::<CU64<2>>(n);
    ex_deque_ty::<CU64<4>>(n);
    ex_deque_ty::<DU64<2>>(n);
    if let Ok(pool) = rayon::ThreadPoolBuilder::new().num_threads(1).build() {
        pool.install(|| { core::hint::black_box(n); });
    }
}

#[inline(never)]
async fn ex_tokio_payload<T: Send + Sync + Clone + 'static>(val: T) {
    let v0 = val.clone();
    let h1 = tokio::spawn(async move { core::hint::black_box(v0) });
    let _ = core::hint::black_box(h1.await);
    let v1 = val.clone();
    let h2 = tokio::task::spawn_blocking(move || core::hint::black_box(v1));
    let _ = core::hint::black_box(h2.await);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<T>(4);
    let _ = tx.send(val.clone()).await;
    let _ = core::hint::black_box(rx.recv().await);
    let (utx, mut urx) = tokio::sync::mpsc::unbounded_channel::<T>();
    let _ = utx.send(val.clone());
    let _ = core::hint::black_box(urx.recv().await);
    let (otx, orx) = tokio::sync::oneshot::channel::<T>();
    let _ = otx.send(val.clone());
    let _ = core::hint::black_box(orx.await);
    let (btx, mut brx) = tokio::sync::broadcast::channel::<T>(4);
    let _ = btx.send(val.clone());
    let _ = core::hint::black_box(brx.recv().await);
    let (wtx, mut wrx) = tokio::sync::watch::channel::<T>(val.clone());
    let _ = wtx.send(val.clone());
    let _ = core::hint::black_box(wrx.changed().await);
    let mx = tokio::sync::Mutex::new(val.clone());
    let _ = core::hint::black_box(&*mx.lock().await);
    let rw = tokio::sync::RwLock::new(val);
    let _ = core::hint::black_box(&*rw.read().await);
    let _ = core::hint::black_box(&mut *rw.write().await);
}

#[inline(never)]
async fn ex_http_h2_hyper(buf: &[u8]) {
    let mut bm = BytesMut::with_capacity(64);
    bm.put_slice(buf);
    let b: Bytes = bm.freeze();
    let req = http::Request::builder()
        .method("POST")
        .uri("https://example.invalid/")
        .header("content-type", "application/json")
        .body(hyper::Body::from(b.clone()))
        .unwrap();
    let resp = http::Response::builder()
        .status(200)
        .header("x-test", "1")
        .body(hyper::Body::from(b.clone()))
        .unwrap();
    core::hint::black_box((&req, &resp));

    if core::hint::black_box(false) {
        let client = hyper::Client::builder().http2_only(true).build_http::<hyper::Body>();
        let _ = core::hint::black_box(client.request(req).await);
        let client1 = hyper::Client::new();
        let req2 = http::Request::builder().uri("http://127.0.0.1:1/").body(hyper::Body::empty()).unwrap();
        let _ = core::hint::black_box(client1.request(req2).await);

        if let Ok(stream) = tokio::net::TcpStream::connect("127.0.0.1:1").await {
            if let Ok((mut send_req, conn)) = h2::client::handshake(stream).await {
                tokio::spawn(async move { let _ = conn.await; });
                let hreq = http::Request::new(());
                if let Ok((resp_fut, mut send_stream)) = send_req.send_request(hreq, false) {
                    let _ = send_stream.send_data(b.clone(), true);
                    if let Ok(r) = resp_fut.await {
                        let mut body = r.into_body();
                        while let Some(chunk) = body.data().await {
                            let _ = core::hint::black_box(chunk);
                        }
                    }
                }
            }
        }
        if let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await {
            if let Ok((sock, _)) = listener.accept().await {
                if let Ok(mut conn) = h2::server::handshake(sock).await {
                    while let Some(res) = conn.accept().await {
                        if let Ok((_req, mut respond)) = res {
                            let _ = respond.send_response(http::Response::new(()), true);
                        }
                    }
                }
            }
        }
        let mut s = futures_util::stream::iter(vec![Ok::<_, ()>(b.clone())]);
        let _ = core::hint::black_box(s.next().await);
        let mut sink = futures_util::sink::drain::<Bytes>();
        let _ = core::hint::black_box(sink.send(b).await);
        let _ = tokio::time::timeout(Duration::from_millis(1), tokio::time::sleep(Duration::from_millis(1))).await;
    }
}

#[inline(never)]
fn ex_tokio_net(buf: &[u8]) {
    if core::hint::black_box(false) {
        if let Ok(rt) = tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(1).build() {
            rt.block_on(async {
                ex_tokio_payload::<()>(()).await;
                ex_tokio_payload::<u64>(0u64).await;
                ex_tokio_payload::<String>(String::new()).await;
                ex_tokio_payload::<Vec<u8>>(Vec::new()).await;
                ex_tokio_payload::<Bytes>(Bytes::new()).await;
                ex_tokio_payload::<CU64<2>>(CU64::default()).await;
                ex_tokio_payload::<CU64<4>>(CU64::default()).await;
                ex_tokio_payload::<CU64<8>>(CU64::default()).await;
                ex_tokio_payload::<DU64<2>>(DU64::default()).await;
                ex_tokio_payload::<DU64<4>>(DU64::default()).await;
                ex_tokio_payload::<Result<Vec<u8>, String>>(Ok(Vec::new())).await;
                ex_http_h2_hyper(buf).await;
            });
        }
        if let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
            rt.block_on(async {
                ex_tokio_payload::<()>(()).await;
                ex_tokio_payload::<Vec<u8>>(Vec::new()).await;
                ex_http_h2_hyper(buf).await;
            });
        }
    }
}

pub fn run_all(buf: &[u8]) {
    core::hint::black_box(p11cs::a as fn(&_) -> _);
    core::hint::black_box(p11cs::b as fn(&_) -> _);
    core::hint::black_box(p11cs::f3 as fn(&_) -> _);
    core::hint::black_box(p11cs::f4 as fn(&_) -> _);
    core::hint::black_box(p11cs::f5 as fn(&_) -> _);
    core::hint::black_box(evr::a as fn(&_) -> _);
    core::hint::black_box(evr::b as fn(&_) -> _);
    core::hint::black_box(evr::e as fn(&_) -> _);
    ex_primitive_types(buf);
    ex_chrono(buf);
    ex_rayon(buf.len());
    ex_tokio_net(buf);
}

pub mod evr {
    use alloy_primitives::Bytes;
    use serde::Serialize;
    #[derive(Serialize)]
    pub struct EvmRawTxAction {
        pub data: Bytes,
    }
    #[derive(Serialize)]
    pub struct Other {
        pub input: Bytes,
    }
    #[inline(never)]
    pub fn a(x: &EvmRawTxAction) -> serde_json::Result<Vec<u8>> {
        serde_json::to_vec(x)
    }
    #[inline(never)]
    pub fn b(x: &Other) -> serde_json::Result<Vec<u8>> {
        serde_json::to_vec(x)
    }
    #[inline(never)]
    pub fn e(x: &[u8]) -> String {
        const_hex::encode_prefixed(x)
    }
}

pub mod p11cs {
    #[derive(Serialize)]
    pub struct Status3 {
        pub n3: u32,
        pub v3: Vec<Option<H160>>,
    }
    #[inline(never)]
    pub fn f3(x: &Status3) -> serde_json::Result<Vec<u8>> {
        serde_json::to_vec(x)
    }
    #[derive(Serialize)]
    pub struct Status4 {
        pub n4: u32,
        pub v4: Vec<Option<H160>>,
    }
    #[inline(never)]
    pub fn f4(x: &Status4) -> serde_json::Result<Vec<u8>> {
        serde_json::to_vec(x)
    }
    #[derive(Serialize)]
    pub struct Status5 {
        pub n5: u32,
        pub v5: Vec<Option<H160>>,
    }
    #[inline(never)]
    pub fn f5(x: &Status5) -> serde_json::Result<Vec<u8>> {
        serde_json::to_vec(x)
    }
    use primitive_types::H160;
    use serde::Serialize;
    #[derive(Serialize)]
    pub struct Status {
        pub height: u64,
        pub validators: Vec<Option<H160>>,
    }
    #[derive(Serialize)]
    pub struct Status2 {
        pub list: Vec<Option<H160>>,
    }
    #[inline(never)]
    pub fn a(x: &Status) -> serde_json::Result<Vec<u8>> {
        serde_json::to_vec(x)
    }
    #[inline(never)]
    pub fn b(x: &Status2) -> serde_json::Result<Vec<u8>> {
        serde_json::to_vec(x)
    }
}
