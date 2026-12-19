//! MIT. Single and batch JSON-RPC request cancellation probe.
use jsonrpsee_types::{Id, Request};
use std::{future::Future, hint::black_box, pin::Pin};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Wait = Pin<Box<dyn Future<Output = ()> + Send>>;
type Callback = fn(Id<'_>, &str) -> Wait;

async fn lookup(bytes: &[u8], limit: &u64, callback: &Callback) {
    if let Ok(request) = serde_json::from_slice::<Request<'_>>(bytes) {
        let id = request.id.clone();
        let input = black_box(bytes);
        let name = black_box(request.method.as_ref());
        if name.is_empty() {
            drop(request.id);
            return;
        }
        let params = request.params.clone();
        let extensions = request.extensions.clone();
        if *limit > 0 {
            black_box((params, extensions));
            callback(id, name).await;
            black_box(input);
            black_box(name);
        }
    }
}
fn keep<F: Future>(_: F) {
    black_box(std::ptr::drop_in_place::<F> as unsafe fn(_));
}
fn main() {
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(_));
    black_box(collect as fn(_, _, _, _));
    let f: Callback = |_, _| Box::pin(async {});
    keep(lookup(black_box(&[]), &0, &f));
    keep(batch(black_box(vec![]), &0, &f, 0, false));
}
use jsonrpsee_core::server::BatchResponseBuilder;
#[allow(dead_code)]
struct Item(String, [u64; 4]);
async fn batch(inputs: Vec<&[u8]>, limit: &u64, callback: &Callback, index: usize, trace: bool) {
    let key = black_box([index as u32; 3]);
    let key2 = black_box([index as u32; 5]);
    let tag = black_box(Some([0u8; 16]));
    black_box(trace);
    let mut items = Vec::<Item>::new();
    let mut builder = BatchResponseBuilder::new_with_limit(8192);
    for input in inputs {
        lookup(input, limit, callback).await;
        items.push(Item(String::new(), [0; 4]));
        black_box((&mut builder, key, key2, tag));
    }
    black_box(items);
    black_box(builder);
}
use http::HeaderMap;
use jsonrpsee_core::server::Methods;
use std::{net::SocketAddr, sync::Arc};
use support::{Data, Limit};
struct Service(Arc<Data>, Arc<Limit>, Methods);
fn route(
    body: Vec<u8>,
    headers: HeaderMap,
    remote: SocketAddr,
    service: Service,
) -> impl Future<Output = ()> {
    async move {
        black_box((&body, &headers, &remote));
        let budget = black_box(1u64);
        let callback: Callback = |_, _| Box::pin(async {});
        let peer = black_box(Some([0u8; 16]));
        let stamp = black_box([0u32; 4]);
        let link = black_box(&headers);
        let method = black_box(&service.2);
        let context = black_box(headers.get("origin").cloned());
        if black_box(body.first()) == Some(&91) {
            drop(context);
            if let Ok(items) = parse(&body) {
                batch(items, &budget, &callback, 0, false).await;
            }
        } else {
            drop(context);
            lookup(&body, &budget, &callback).await;
        }
        black_box((
            &headers, remote, peer, stamp, link, method, &service.0, &service.1,
        ));
    }
}
fn collect(body: Vec<u8>, headers: HeaderMap, remote: SocketAddr, service: Service) {
    keep(route(body, headers, remote, service))
}

#[allow(dead_code)]
enum Reason {
    Message(Box<str>),
    Io(std::io::Error),
    Invalid,
}
#[allow(dead_code)]
struct Invalid {
    reason: Reason,
    line: usize,
    column: usize,
}
fn parse(bytes: &[u8]) -> Result<Vec<&[u8]>, Box<Invalid>> {
    serde_json::from_slice(bytes).map_err(|e| {
        Box::new(Invalid {
            line: e.line(),
            column: e.column(),
            reason: Reason::Message(e.to_string().into_boxed_str()),
        })
    })
}
