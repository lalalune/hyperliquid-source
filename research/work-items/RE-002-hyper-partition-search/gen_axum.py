"""gen_ax.py SEED DIR FAMILY: axum server + optional forked Hyper client. Prints D."""
import random,sys,os
seed,out,fam=int(sys.argv[1]),sys.argv[2],sys.argv[3]
r=random.Random(f'{fam}{seed}'); os.makedirs(out,exist_ok=True)
H='hyper_fork::client::HttpConnector'; T=f'hyper_tls::HttpsConnector<{H}>'
body=[]; calls=[]
nr=r.randrange(1,5)
hs=''
for i in range(nr):
    k=r.choice(['json','json','text','get','ws'])
    if k=='json': hs+=f'''#[derive(serde::Deserialize)] pub struct Q{i} {{ a: u64, b: String }}
#[derive(serde::Serialize)] pub struct A{i} {{ a: u64, b: Vec<String> }}
async fn h{i}(State(s): State<Arc<S>>, ConnectInfo(p): ConnectInfo<SocketAddr>, Json(q): Json<Q{i}>) -> Json<A{i}> {{ s.touch(p).await; Json(A{i} {{ a: q.a, b: vec![q.b] }}) }}
'''
    elif k=='text': hs+=f'async fn h{i}(State(s): State<Arc<S>>, h: HeaderMap, b: String) -> Result<String, (StatusCode, String)> {{ if h.len() > {i+3} {{ Err((StatusCode::BAD_REQUEST, b)) }} else {{ s.touch("127.0.0.1:1".parse().unwrap()).await; Ok(b) }} }}\n'
    elif k=='get': hs+=f'async fn h{i}(State(s): State<Arc<S>>) -> impl IntoResponse {{ s.touch("127.0.0.1:1".parse().unwrap()).await; "ok" }}\n'
    else: hs+=f'''async fn h{i}(ws: WebSocketUpgrade, State(s): State<Arc<S>>) -> Response {{ ws.on_upgrade(move |mut k: WebSocket| async move {{ while let Some(Ok(m)) = k.recv().await {{ s.touch("127.0.0.1:1".parse().unwrap()).await; if k.send(m).await.is_err() {{ break }} }} }}) }}\n'''
    body.append((i,'get' if k in('get','ws') else 'post'))
routes=''.join(f'.route("/r{i}", {m}(h{i}))' for i,m in body)
serve=r.choice(['into_make_service_with_connect_info::<SocketAddr>()']*3+['into_make_service()'])
hs+=f'''async fn server(a: SocketAddr, s: Arc<S>) {{
    let app = Router::new(){routes}.with_state(s);
    let _ = axum::Server::bind(&a).serve(app.{serve}).await;
}}
'''
calls.append(r.choice(['rt.block_on(server(bb("127.0.0.1:1".parse().unwrap()), Arc::new(S::default())));','rt.spawn(server(bb("127.0.0.1:1".parse().unwrap()), Arc::new(S::default())));']))
for n in range(r.choice([0,1,1,1,2])):
    conn,mk=r.choice([(T,'hyper_tls::HttpsConnector::new()')]*3+[(H,'hyper_fork::client::HttpConnector::new()')])
    opts=r.choice(['','','','.pool_max_idle_per_host(0)','.http2_only(true)'])
    q=r.choice(['c.get(uri)','c.request(hyper_fork::Request::post(uri).body(hyper_fork::Body::from(vec![1u8,2,3])).unwrap())'])
    hs+=f'''async fn cl{n}(uri: http::Uri) -> usize {{
    let c: hyper_fork::Client<{conn}, hyper_fork::Body> = hyper_fork::Client::builder(){opts}.build({mk});
    match {q}.await {{ Ok(r) => hyper_fork::body::to_bytes(r.into_body()).await.map(|b| b.len()).unwrap_or(0), Err(_) => 0 }}
}}
'''
    calls.append(f'println!("{{}}", rt.block_on(cl{n}(bb("https://127.0.0.1:1/".parse().unwrap()))));')
nc=r.choice([0,0,1,2,4,8,12,20,30]) if 'X' not in fam else r.choice([0,3,8,16,24,40]); comp=''
for i in range(nc):
    k=int(10**r.uniform(1.0,3.7 if 'X' not in fam else 4.3))
    comp+=f'mod c{i} {{ #[inline(never)] pub fn f(x: &mut [u64]) {{\n'+''.join(f'x[{r.randrange(16)}] = x[{r.randrange(16)}].rotate_left({r.randrange(64)}) ^ x[{r.randrange(16)}];\n' for _ in range(k//8+1))+'} }\n'
    calls.append(f'c{i}::f(&mut bb([1u64; 16]));')
main='''#![allow(unused)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box as bb; use std::{net::SocketAddr, sync::Arc};
use axum::{Router, Json, extract::{State, ConnectInfo, ws::{WebSocket, WebSocketUpgrade}}, response::{IntoResponse, Response}, routing::{get, post}, http::{HeaderMap, StatusCode}};
#[derive(Default)] pub struct S { n: tokio::sync::Mutex<u64> }
impl S { async fn touch(&self, p: SocketAddr) { *self.n.lock().await += p.port() as u64; } }
'''+hs+comp+'fn main() {\n    let rt = tokio::runtime::Runtime::new().unwrap();\n'+''.join('    '+c+'\n' for c in calls)+'}\n'
open(out+'/main.rs','w').write(main)
D=r.choice([2,3,4,5,6,7,8,9,10,12,14,16,16,16,18,20,24,32])
if 'X' in fam: D='def' if r.random()<.6 else D
print(D)
