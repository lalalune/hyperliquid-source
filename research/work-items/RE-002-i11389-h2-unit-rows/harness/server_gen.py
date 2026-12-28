"""server_gen.py OUT VENDOR CLIENT : axum server harness. CLIENT is the tree of client_gen.py; its padded h2 and tokio copies are reused."""
import sys,shutil,re
from pathlib import Path
R=Path.cwd(); O=Path(sys.argv[1]).resolve(); V=Path(sys.argv[2]).resolve(); C=Path(sys.argv[3]).resolve()
if O.exists(): shutil.rmtree(O)
(O/'cons/src').mkdir(parents=True); (O/'src').mkdir(); (O/'.cargo').mkdir()
shutil.copytree(C/'h2',O/'h2')
PAD='''
#[doc(hidden)]
#[inline(never)]
#[allow(missing_docs, unreachable_pub, dead_code)]
pub fn __hlpad<const N: u32>(x: u64) -> u64 {
    let mut a = x;
%s    a
}
'''%''.join('    a = a.rotate_left(N).wrapping_mul(%d) ^ (a >> %d);\n'%(0x9e3779b97f4a7c15^(i*0x1000193),i%31+1) for i in range(240))
HY={'error':('error.rs','error'),'h1_encode':('proto/h1/encode.rs','proto::h1::encode'),'h1_decode':('proto/h1/decode.rs','proto::h1::decode'),'h1_io':('proto/h1/io.rs','proto::h1::io'),'h1_role':('proto/h1/role.rs','proto::h1::role'),
 'h1_conn':('proto/h1/conn.rs','proto::h1::conn'),'h1_dispatch':('proto/h1/dispatch.rs','proto::h1::dispatch'),'proto':('proto/mod.rs','proto'),'h2_mod':('proto/h2/mod.rs','proto::h2'),'h2_server':('proto/h2/server.rs','proto::h2::server'),
 'upgrade':('upgrade.rs','upgrade'),'svc_http':('service/http.rs','service::http'),'svc_util':('service/util.rs','service::util'),'rewind':('common/io/rewind.rs','common::io::rewind'),'server':('server/server.rs','server::server'),'conn':('server/conn.rs','server::conn'),
 'exec':('common/exec.rs','common::exec'),'body':('body/body.rs','body::body'),'tcp':('server/tcp.rs','server::tcp'),'buf':('common/buf.rs','common::buf'),'h2_ping':('proto/h2/ping.rs','proto::h2::ping')}
TJ={'join':('runtime/task/join.rs','runtime::task::join'),'sched':('runtime/scheduler/mod.rs','runtime::scheduler'),'handle':('runtime/handle.rs','runtime::handle'),'cur':('runtime/context/current.rs','runtime::context::current')}
def patch(name,d,mods,strip=('Cargo.lock','.cargo-ok','Cargo.toml.orig','.cargo_vcs_info.json','.cargo-checksum.json')):
    for f in strip: (d/f).unlink(missing_ok=True)
    lib=''
    for n,(f,p) in mods.items():
        q=d/'src'/f; q.write_text(q.read_text(encoding="utf-8")+PAD, encoding="utf-8"); lib+=f'    pub use crate::{p}::__hlpad as {n};\n'
    for q in (d/'src').rglob('*.rs'):
        t=q.read_text(encoding="utf-8"); q.write_text(re.sub(r'(?m)^(\s*)(?:pub\(super\) )?mod (\w+);',r'\1pub(crate) mod \2;',t), encoding="utf-8")
    q=d/'src/lib.rs'; t=q.read_text(encoding="utf-8")
    if 'pub mod __pads {' in t: t=t.replace('pub mod __pads {\n','pub mod __pads {\n'+lib)
    else: t+='\n#[doc(hidden)]\n#[allow(missing_docs, unreachable_pub)]\npub mod __pads {\n'+lib+'}\n'
    q.write_text(t, encoding="utf-8")
shutil.copytree(V/'hyper-0.14.29',O/'hyper'); patch('hyper',O/'hyper',HY)
shutil.copytree(V/'http-0.2.12',O/'http'); patch('http',O/'http',{'ext':('extensions.rs','extensions'),'hmap':('header/map.rs','header::map'),'req':('request.rs','request')})
shutil.copytree(V/'futures-channel-0.3.31',O/'futures-channel'); patch('futures-channel',O/'futures-channel',{'mpsc':('mpsc/mod.rs','mpsc'),'oneshot':('oneshot.rs','oneshot'),'queue':('mpsc/queue.rs','mpsc::queue')})
shutil.copytree(V/'tower-0.4.13',O/'tower'); patch('tower',O/'tower',{'oneshot':('util/oneshot.rs','util::oneshot'),'map_future':('util/map_future.rs','util::map_future'),'boxed_clone':('util/boxed_clone.rs','util::boxed_clone')})
shutil.copytree(V/'axum-0.6.20',O/'axum'); patch('axum',O/'axum',{'routing':('routing/mod.rs','routing'),'method_routing':('routing/method_routing.rs','routing::method_routing'),'path_router':('routing/path_router.rs','routing::path_router'),'route':('routing/route.rs','routing::route'),'extension':('extension.rs','extension'),'handler':('handler/mod.rs','handler'),'json':('json.rs','json')})
shutil.copytree(V/'axum-core-0.3.4',O/'axum-core'); patch('axum-core',O/'axum-core',{'reqparts':('extract/request_parts.rs','extract::request_parts'),'body':('body.rs','body')})
shutil.copytree(C/'tokio',O/'tokio'); patch('tokio',O/'tokio',TJ)
(O/'.cargo/config.toml').write_text(f'[source.crates-io]\nreplace-with = "v"\n[source.v]\ndirectory = "{V}"\n', encoding="utf-8")
D='''axum = { version = "=0.6.20", default-features = false, features = ["http1", "http2", "json", "query", "tokio"] }
hyper = { version = "=0.14.29", features = ["client", "server", "http1", "http2", "tcp", "runtime"] }
h2 = "=0.3.26"
serde_json = "=1.0.151"
tracing = { version = "=0.1.41", features = ["log"] }
tracing-core = "=0.1.34"
log = { version = "=0.4.35", features = ["max_level_off"] }
tokio = { version = "=1.53.1", features = ["full"] }
tokio-util = { version = "=0.7.11", features = ["codec"] }
tikv-jemallocator = "=0.6.0"
'''
(O/'Cargo.toml').write_text('[package]\nname = "hl_ax_probe"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\ncons = { path = "cons" }\ntikv-jemallocator = "=0.6.0"\n[profile.release]\nlto = "thin"\noverflow-checks = true\nstrip = "symbols"\n\n[patch.crates-io]\nh2 = { path = "h2" }\nhyper = { path = "hyper" }\nhttp = { path = "http" }\ntower = { path = "tower" }\naxum = { path = "axum" }\naxum-core = { path = "axum-core" }\nfutures-channel = { path = "futures-channel" }\ntokio = { path = "tokio" }\n', encoding="utf-8")
(O/'cons/Cargo.toml').write_text('[package]\nname = "cons"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\n'+D, encoding="utf-8")
(O/'src/main.rs').write_text('''#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { cons::drive(std::hint::black_box(std::env::args().count())); }
''', encoding="utf-8")
t=(R/'research/work-items/RE-002-node115-hyper-h2-instances/harness/axum/Cargo.lock').read_text(encoding="utf-8")
(O/'Cargo.lock').write_text(t, encoding="utf-8")

q=O/'cons/Cargo.toml'; t=q.read_text(encoding="utf-8")
if '\nhttp = ' not in t: q.write_text(t.replace('\nhyper = ','\nhttp = "=0.2.12"\ntower = { version = "=0.4.13", default-features = false, features = ["util"] }\naxum-core = "=0.3.4"\nfutures-channel = "=0.3.31"\nhyper = ',1), encoding="utf-8")
