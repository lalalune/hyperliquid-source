#!/usr/bin/env python3
"""gen.py OUT VENDOR : write the harness of RE-002-i11388-hyper-unit-grouping and extend it. Run from the repository root.

Changes: itoa 1.0.11 in the fork (its version in #115, PR #20784), more modules with padding of their own, a crate `up`
below the consumer, and a different constant in the padding of every module.
"""
import json,re,shutil,subprocess,sys,zlib
from pathlib import Path
O=Path(sys.argv[1]).resolve(); V=Path(sys.argv[2]).resolve()
subprocess.run([sys.executable,'research/work-items/RE-002-i11388-hyper-unit-grouping/harness/gen.py',str(O),str(V)],check=True)
def sub(p,a,b,n=1):
    q=O/p; t,k=re.subn(a,b,q.read_text()); assert k==n,(p,a,k); q.write_text(t)
sub('hyper-fork/Cargo.toml',r'(\[dependencies\.itoa\]\nversion = )"[^"]*"',r'\1"1.0.5"')
sub('hyper-fork/src/proto/h1/role.rs',r'let _ = ::itoa::write\(&mut dst, len\);','extend(dst, ::itoa::Buffer::new().format(len).as_bytes());')
ck=json.loads((V/'itoa-1.0.11/.cargo-checksum.json').read_text())['package']
sub('Cargo.lock',r'\[\[package\]\]\nname = "itoa"\nversion = "0\.4\.8"\n[^\[]*','')
sub('Cargo.lock',r'(name = "itoa"\nversion = ")1\.0\.19("\nsource = "[^"]+"\nchecksum = ")[0-9a-f]+',r'\g<1>1.0.11\g<2>'+ck)
q=O/'Cargo.lock'; q.write_text(re.sub(r'"itoa [\d.]+"','"itoa"',q.read_text()))
# hyper::body (take_full_data) is a module of its own beside hyper::body::body
t=(O/'hyper-fork/src/error.rs').read_text(); q=O/'hyper-fork/src/body/mod.rs'
q.write_text(q.read_text()+t[t.rindex('#[doc(hidden)]'):])
sub('hyper-fork/src/lib.rs',r'pub use crate::error::__hlpad as herr;','pub use crate::error::__hlpad as herr;\n    pub use crate::body::__hlpad as body_mod;')
# pin-project-lite: UnsafeDropInPlaceGuard::drop holds the drop of a finished future and is a module of its own
d=O/'pin-project-lite'; shutil.copytree(V/'pin-project-lite-0.2.18',d)
for f in('Cargo.lock','.cargo-ok','Cargo.toml.orig','.cargo_vcs_info.json','.cargo-checksum.json'): (d/f).unlink(missing_ok=True)
sub('pin-project-lite/src/lib.rs',r'(?m)^pub mod __private \{\n','pub mod __private {\n'+t[t.rindex('#[doc(hidden)]'):].replace('\\','\\\\'))
q=d/'src/lib.rs'; q.write_text(q.read_text()+'\n#[doc(hidden)]\n#[allow(missing_docs)]\npub mod __pads { pub use crate::__private::__hlpad as guard; }\n')
q=O/'Cargo.toml'; q.write_text(re.sub(r'(tokio-native-tls = "=0.3.1"\n)',r'\1pin-project-lite = "=0.2.18"\n',q.read_text())+'pin-project-lite = { path = "pin-project-lite" }\n')
q=O/'cons/Cargo.toml'; q.write_text(q.read_text()+'pin-project-lite = "=0.2.18"\n')
# more modules of their own
P=t[t.rindex('#[doc(hidden)]'):]
def more(crate,rows):
    lib=''
    for n,(f,p) in rows.items():
        q=O/crate/'src'/f; q.write_text(q.read_text()+'\n'+P); lib+='    pub use crate::%s::__hlpad as %s;\n'%(p,n)
    sub(crate+'/src/lib.rs',r'pub mod __pads \{\n','pub mod __pads {\n'+lib)
more('hyper-fork',{'upgrade':('upgrade.rs','upgrade')})
more('tokio',{'taskmod':('runtime/task/mod.rs','runtime::task')})
more('h2',{'recv':('proto/streams/recv.rs','proto::streams::recv'),'goaway':('proto/go_away.rs','proto::go_away'),'pingpong':('proto/ping_pong.rs','proto::ping_pong')})
d=O/'tokio-util'; shutil.copytree(V/'tokio-util-0.7.11',d)
for f in('Cargo.lock','.cargo-ok','Cargo.toml.orig','.cargo_vcs_info.json','.cargo-checksum.json'): (d/f).unlink(missing_ok=True)
sub('tokio-util/src/codec/mod.rs',r'(?m)^mod framed_impl;','pub(crate) mod framed_impl;')
q=d/'src/lib.rs'; q.write_text(q.read_text()+'\n#[doc(hidden)]\n#[allow(missing_docs)]\npub mod __pads {\n}\n')
more('tokio-util',{'framed':('codec/framed_impl.rs','codec::framed_impl')})
q=O/'Cargo.toml'; q.write_text(re.sub(r'(tokio-native-tls = "=0.3.1"\n)',r'\1tokio-util = { version = "=0.7.11", features = ["codec"] }\n',q.read_text())+'tokio-util = { path = "tokio-util" }\n')
q=O/'cons/Cargo.toml'; q.write_text(q.read_text()+'tokio-util = { version = "=0.7.11", features = ["codec"] }\n')
# up: a crate below the consumer that already uses the same client. rustc then takes its #[inline(never)] generic
# functions (Arc::drop_slow, RawTable::reserve_rehash) from there, as #115 does with its first hyper consumer.
(O/'up/src').mkdir(parents=True)
(O/'up/Cargo.toml').write_text('[package]\nname = "up"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\nhyper = { version = "=0.14.16", features = ["client", "server", "http1", "http2", "tcp", "runtime", "stream"] }\nhyper-tls = "=0.5.0"\n')
(O/'up/src/lib.rs').write_text('use hyper::{Body, Client, client::HttpConnector};\nuse hyper_tls::HttpsConnector;\npub type C = Client<HttpsConnector<HttpConnector>, Body>;\n#[inline(never)]\npub fn mk() -> C { Client::builder().build(HttpsConnector::new()) }\npub async fn send(c: C, uri: hyper::Uri) -> Result<hyper::Response<Body>, hyper::Error> { c.request(hyper::Request::post(uri).body(Body::empty()).unwrap()).await }\npub fn boxed(c: C, uri: hyper::Uri) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<hyper::Response<Body>, hyper::Error>>>> { Box::pin(send(c, uri)) }\n')
q=O/'cons/Cargo.toml'; q.write_text(q.read_text()+'up = { path = "../up" }\n')
# a different constant in the padding of every module: LLVM merges equal functions of one unit, which would hide who shares it
for q in sorted(O.rglob('*.rs')):
    t=q.read_text()
    if 'fn __hlpad' in t: q.write_text(t.replace('    let mut a = x;\n','    let mut a = x ^ %d;\n'%zlib.crc32(str(q.relative_to(O)).encode())))
# In #115 the unit of hyper::error also holds first-party code that boxes an io::Error; this generic function stands for it.
q=O/'hyper-fork/src/error.rs'
q.write_text(q.read_text()+'''
#[doc(hidden)]
#[allow(missing_docs, unreachable_pub, dead_code)]
#[inline(never)]
pub fn __boxed<E: StdError + Send + Sync + 'static>(e: E) -> Box<dyn StdError + Send + Sync> {
    Box::new(e)
}
''')
sub('hyper-fork/src/lib.rs',r'pub use crate::error::__hlpad as herr;',r'pub use crate::error::{__boxed, __hlpad as herr};')
