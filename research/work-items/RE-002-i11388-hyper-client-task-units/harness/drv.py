#!/usr/bin/env python3
"""drv.py HARNESS own|up "UNPADDED... [/ name=count]" : write the consumer crate and the codegen-unit counts.

The consumer posts one request through a hyper client with the TLS connector, which instantiates the client code. Every
module that is not named gets 26 padding functions, so it fills a codegen unit of its own; the named ones share a unit.
`/ name=count` gives one more module that many paddings: a small unit that takes the leftovers rustc merges last.
own: the consumer builds the client. up: it takes the client from the crate `up`, which already uses that client type.
"""
import sys
from pathlib import Path

MODULES = """
client_client client_conn connect_http connect_dns client_dispatch client_pool lazy exec h1_conn
h1_dispatch h1_encode h1_decode h1_io h1_role h2_mod h2_client h2_ping oneshot buf body body_mod herr user st.box
st.pin st.vec st.arc st.opt st.vd st.pfn st.hm h2.h2_client h2.streams h2.prioritize h2.h2_conn
h2.framed_write h2.framed_read h2.share h2.send h2.buffer h2.store h2.counts h2.settings h2.codec fu.map
fu.fns fu.select fu.flatten fu.either fu.ready fu.fpoll ht.hmap ht.req ht.resp ht.uri ht.scheme ht.auth
ht.ext fc.fmpsc fc.foneshot fc.fqueue to.harness to.tcore to.raw to.tlist to.toneshot to.chan to.clist
to.spawn to.socket to.timeout to.ct to.mth to.ctxrt to.park to.sharded to.pollev to.iodrv to.cblock
tl.tls_client tl.tls_stream tn.root nt.root nt.imp os.ssl os.bio os.sslerr os.sslcon pl.guard
upgrade to.taskmod h2.recv h2.goaway h2.pingpong tu.framed st.io
""".split()
CRATES = dict(h2="h2", fu="futures_util", ht="http", fc="futures_channel", to="tokio", tl="hyper_tls",
              tn="tokio_native_tls", nt="native_tls", os="openssl", pl="pin_project_lite", tu="tokio_util")
STD = dict(box="Box<F<N>>", pin="std::pin::Pin<F<N>>", vec="Vec<F<N>>", arc="std::sync::Arc<F<N>>", opt="Option<F<N>>",
           vd="std::collections::VecDeque<F<N>>", pfn="std::future::PollFn<F<N>>", io="std::io::Take<F<N>>", hm="std::collections::HashMap<F<N>, u8>")
PADS = 26
HEAD = """use hyper::{Body, Client, Request, client::HttpConnector};
use hyper_tls::HttpsConnector;
type C = Client<HttpsConnector<HttpConnector>, Body>;
fn mk() -> C { Client::builder().build(HttpsConnector::new()) }
pub async fn post(uri: hyper::Uri, body: Vec<u8>) -> Result<usize, hyper::Error> {
    let c = mk();
    let r = c.request(Request::post(uri).body(Body::from(body)).unwrap()).await?;
    Ok(hyper::body::to_bytes(r.into_body()).await?.len())
}
pub fn drive(n: usize) {
    if n > 9 { println!("{}", hyper::__pads::__boxed(std::io::Error::from_raw_os_error(n as i32))); }
    let rt = tokio::runtime::Runtime::new().unwrap();
    if n > 7 { println!("{:?}", rt.block_on(post(std::hint::black_box("https://127.0.0.1:1/".parse().unwrap()), vec![1])).is_ok()); }
    println!("{}", PADS[n % PADS.len()](n as u64));
}
"""

groups = [g.split() for g in sys.argv[3].split("/")]
harness, client = Path(sys.argv[1]), sys.argv[2]
COUNT = {n: int(c or 0) for n, _, c in (x.partition("=") for g in groups for x in g)}
unpadded = [m for m in COUNT if not COUNT[m]]
assert set(COUNT) <= set(MODULES)
padded = [m for m in MODULES if m not in unpadded]
std = [m[3:] for m in padded if m.startswith("st.")]
entries = ["own::<0>"]
for m in padded:
    prefix, _, name = m.rpartition(".")
    if prefix != "st" and m != "user":
        entries += ["%s::__pads::%s::<%d>" % (CRATES.get(prefix, "hyper"), name, i) for i in range(COUNT.get(m, PADS))]
entries += ["<%s as Big>::big" % STD[k].replace("F<N>", "F<%d>" % i) for k in std for i in range(COUNT.get("st." + k, PADS))]
if "user" in padded:
    entries += ["own::<%d>" % i for i in range(1, COUNT.get("user", PADS))]
body = "    let mut a = x;\n" + "".join("    a = a.rotate_left(N).wrapping_mul(%d) ^ (a >> %d);\n" % (
    0x9e3779b97f4a7c15 ^ (i * 0x1000193), i % 31 + 1) for i in range(240)) + "    a\n}\n"
out = HEAD + "pub static PADS: &[fn(u64) -> u64] = &[" + ",".join(entries) + "];\n"
out += "#[inline(never)]\nfn own<const N: u32>(x: u64) -> u64 {\n" + body
out += "pub struct F<const N: u32>;\ntrait Big { fn big(x: u64) -> u64; }\n"
for k in std:
    out += "impl<const N: u32> Big for %s {\n#[inline(never)]\nfn big(x: u64) -> u64 {\n%s}\n" % (STD[k], body)
if client == "up":
    out = out.replace("fn mk() -> C { Client::builder().build(HttpsConnector::new()) }", "use up::mk;")
(harness / "cons/src/lib.rs").write_text(out)
toml = harness / "Cargo.toml"
toml.write_text(toml.read_text() + "".join("[profile.release.package.%s]\ncodegen-units = %s\n" % row for row in (
    ("cons", len(MODULES) - len(COUNT) + len(groups)), ("h2", 8))))
