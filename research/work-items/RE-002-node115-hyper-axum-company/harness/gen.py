"""gen.py SEED SRC: random company for an axum server with the forked client in one crate."""
import random,sys,json
def config(seed):
    r=random.Random(seed)
    parts=''.join(p for p in 'abgrt' if r.random()<.45) or r.choice('abgr')
    return dict(seed=seed,parts=parts,cgu=r.choice([1,2,3,4,5,6,7,8,9,10,12,14,16,16,16,20,24,32]),
                ballast=[int(10**r.uniform(2,4.3)) for _ in range(r.choice([0,0,1,2,3,5,8,14]))])
P={'a':('''async fn info(State(s): State<Arc<String>>, ConnectInfo(c): ConnectInfo<SocketAddr>, Json(v): Json<serde_json::Value>) -> Response {
    (axum::http::StatusCode::OK, format!("{s}{c}{v}")).into_response()
}
async fn health() -> &'static str { "ok" }
pub async fn serve_info(addr: SocketAddr) {
    let app = Router::new().route("/info", post(info)).route("/health", get(health)).with_state(Arc::new(String::new()));
    let _ = axum::Server::bind(&addr).serve(app.into_make_service_with_connect_info::<SocketAddr>()).await;
}''','rt.block_on(L::serve_info(bb("127.0.0.1:1".parse().unwrap())));'),
'b':('''async fn plain(State(s): State<Arc<Vec<u8>>>, b: bytes::Bytes) -> Json<serde_json::Value> {
    Json(serde_json::json!([s.len(), b.len()]))
}
pub async fn serve_plain(addr: SocketAddr) {
    let app = Router::new().route("/evm", post(plain)).with_state(Arc::new(Vec::new()));
    let _ = axum::Server::bind(&addr).serve(app.into_make_service()).await;
}''','rt.block_on(L::serve_plain(bb("127.0.0.1:1".parse().unwrap())));'),
't':('''pub async fn serve_fn(addr: SocketAddr) {
    use hyper::service::{make_service_fn, service_fn};
    let mk = make_service_fn(|_| async { Ok::<_, std::convert::Infallible>(service_fn(|_r: hyper::Request<hyper::Body>| async { Ok::<_, std::convert::Infallible>(hyper::Response::new(hyper::Body::from("ok"))) })) });
    let _ = hyper::Server::bind(&addr).serve(mk).await;
}''','rt.block_on(L::serve_fn(bb("127.0.0.1:1".parse().unwrap())));'),
'g':('''pub async fn client_get_tls(uri: hyperc::Uri) -> usize {
    let c: Client<hyper_tls::HttpsConnector<hyperc::client::HttpConnector>, Body> = Client::builder().build(hyper_tls::HttpsConnector::new());
    match c.get(uri).await { Ok(r) => hyperc::body::to_bytes(r.into_body()).await.map(|b| b.len()).unwrap_or(0), Err(_) => 0 }
}''','println!("{}", rt.block_on(L::client_get_tls(bb("https://127.0.0.1:1/".parse().unwrap()))));'),
'r':('''pub async fn client_req_tls(uri: hyperc::Uri, body: Vec<u8>) -> usize {
    let c: Client<hyper_tls::HttpsConnector<hyperc::client::HttpConnector>, Body> = Client::builder().build(hyper_tls::HttpsConnector::new());
    let req = hyperc::Request::post(uri).body(Body::from(body)).unwrap();
    match c.request(req).await { Ok(r) => hyperc::body::to_bytes(r.into_body()).await.map(|b| b.len()).unwrap_or(0), Err(_) => 0 }
}''','println!("{}", rt.block_on(L::client_req_tls(bb("https://127.0.0.1:1/".parse().unwrap()), vec![1])));')}
def write(c,src):
    lib='''#![forbid(unsafe_code)]
#![allow(unused_imports)]
use axum::{extract::{ConnectInfo, State}, response::{IntoResponse, Response}, routing::{get, post}, Json, Router};
use hyperc::{Body, Client};
use std::{net::SocketAddr, sync::Arc};
'''+'\n'.join(P[p][0] for p in c['parts'])+'\n'
    for i,n in enumerate(c['ballast']):
        lib+=f'pub mod ballast{i} {{\n    #[inline(never)]\n    pub fn run(mut a: u64) -> u64 {{\n'
        lib+=''.join(f'        a = a.rotate_left({k%63+1}) ^ {k+7*i};\n' for k in range(max(1,n//8)))+'        a\n    }\n}\n'
    main='''#![forbid(unsafe_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use h3probe as L;
use std::hint::black_box as bb;
fn main() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let n = bb(std::env::args().count());
'''+''.join(f'    if n > {i+3} {{ {P[p][1]} }}\n' for i,p in enumerate(c['parts']))
    main+=''.join(f'    println!("{{}}", L::ballast{i}::run(n as u64));\n' for i in range(len(c['ballast'])))+'}\n'
    open(src+'/lib.rs','w').write(lib); open(src+'/main.rs','w').write(main)
if __name__=='__main__':
    c=config(int(sys.argv[1])); write(c,sys.argv[2]); print(json.dumps(c))
