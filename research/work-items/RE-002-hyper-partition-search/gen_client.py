"""gen.py SEED DIR FAMILY: random driver composition for the Hyper client (client) or client+axum (axum). Prints D."""
import random,sys,os
seed,out,fam=int(sys.argv[1]),sys.argv[2],sys.argv[3]
r=random.Random(f'{fam}{seed}'); os.makedirs(out,exist_ok=True)
H='hyper::client::HttpConnector'; T=f'hyper_tls::HttpsConnector<{H}>'
def cl(name,conn,mk,opts,req,read):
    q={'get':'c.get(uri)','post':'c.request(Request::post(uri).body(Body::from(vec![1u8,2,3])).unwrap())'}[req]
    rd={'bytes':'hyper::body::to_bytes(r.into_body()).await.map(|b| b.len()).unwrap_or(0)','status':'r.status().as_u16() as usize'}[read]
    return f'''pub async fn {name}(uri: hyper::Uri) -> usize {{
    let c: Client<{conn}, Body> = Client::builder(){opts}.build({mk});
    match {q}.await {{ Ok(r) => {rd}, Err(_) => 0 }}
}}
'''
fns=[]; calls=[]
def add(name,src,call): fns.append(src); calls.append(call)
n=0
picks=['tls']+(['tls'] if r.random()<.5 else [])+(['http'] if r.random()<.45 else [])+(['serve'] if r.random()<.3 else [])
for p in picks:
    n+=1
    if p in('tls','http'):
        conn,mk=(T,'hyper_tls::HttpsConnector::new()') if p=='tls' else (H,'HttpConnector::new()')
        opts=r.choice(['','','.pool_max_idle_per_host(0)','.http2_only(true)','.pool_idle_timeout(std::time::Duration::from_secs(30))'])
        nm=f'{p}_{n}'
        add(nm,cl(nm,conn,mk,opts,r.choice(['get','post']),r.choice(['bytes','bytes','status'])),f'println!("{{}}", rt.block_on(stream::{nm}(bb("https://127.0.0.1:1/".parse().unwrap()))));')
    else:
        opts=r.choice(['','.http2_only(true)','.http1_only(true)'])
        add('serve',f'''pub async fn serve(addr: std::net::SocketAddr) {{
    let mk = make_service_fn(|_| async {{ Ok::<_, std::convert::Infallible>(service_fn(|_r: Request<Body>| async {{ Ok::<_, std::convert::Infallible>(Response::new(Body::from("ok"))) }})) }});
    let _ = Server::bind(&addr){opts}.serve(mk).await;
}}
''','rt.block_on(stream::serve(bb("127.0.0.1:1".parse().unwrap())));')
lib='''#![allow(unused_imports)]
use hyper::{Body, Client, Request, Response, Server}; use hyper::client::HttpConnector;
use hyper::service::{make_service_fn, service_fn};
'''+''.join(fns)+'pub use conversion::retain;\n'
nc=r.choice([0,0,1,2,4,8,12,20,30]) if 'X' not in fam else r.choice([0,3,8,16,24,40]); comp=''; cc=''
for i in range(nc):
    k=int(10**r.uniform(1.0,3.7 if 'X' not in fam else 4.3))
    comp+=f'mod c{i} {{ #[inline(never)] pub fn f(x: &mut [u64]) {{\n'
    comp+=''.join(f'x[{r.randrange(16)}] = x[{r.randrange(16)}].rotate_left({r.randrange(64)}) ^ x[{r.randrange(16)}];\n' for _ in range(k//8+1))
    comp+='} }\n'; cc+=f'    c{i}::f(&mut bb([1u64; 16]));\n'
main='''#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box as bb;
'''+comp+'''fn main() {
    stream::retain();
    let rt = tokio::runtime::Runtime::new().unwrap();
'''+''.join('    '+c+'\n' for c in calls)+cc+'}\n'
open(out+'/library.rs','w').write(lib); open(out+'/main.rs','w').write(main)
open(out+'/conversion.rs','w').write('')
D=r.choice([2,3,4,5,6,7,8,9,10,12,14,16,16,16,18,20,24,32])
if 'X' in fam: D='def' if r.random()<.6 else D
print(D)
