"""client_gen.py OUT VENDOR : write the client harness (gen.py of RE-002-i11388-hyper-unit-grouping, with more padded modules in h2 and
tokio-util). Run from the repository root.

VENDOR is a directory of unpacked published packages (cargo directory source). The fork is hyper 0.14.16 with
RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch, the corrections below, and seven files in the
rustfmt form that the #115 Location rows show (locations.py). Each package copy gets one extra generic function
per module, `__hlpad`; a module whose padding is instantiated gets a codegen unit of its own. Padding is never
part of a compared function. client_drv.py chooses which modules are padded.
"""
import sys,shutil,subprocess,os,re
from pathlib import Path
R=Path.cwd(); O=Path(sys.argv[1]).resolve(); V=Path(sys.argv[2]).resolve()
if O.exists(): shutil.rmtree(O)
O.mkdir(parents=True)
P=R/'research/work-items/RE-002-node115-hyper-client-objects/build.sh'
HP=R/'research/work-items/RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch'
shutil.copytree(V/'hyper-0.14.16',O/'hyper-fork'); shutil.copytree(V/'hyper-tls-0.5.0',O/'hyper-tls-fork')
for d in('hyper-fork','hyper-tls-fork'):
    for f in('Cargo.lock','.cargo-ok','Cargo.toml.orig','.cargo_vcs_info.json','.cargo-checksum.json'): (O/d/f).unlink(missing_ok=True)
subprocess.run(['patch','-s','-p1','-i',str(HP)],cwd=O/'hyper-fork',check=True)
sed='''536d;537d;538a\\    dst_url: String,
539a\\    override_addr: Option<SocketAddr>,
/debug!("connecting to {}", addr);/s/.*//
s/hyper-fork only trying {} on/hyper-fork only trying {:?} on/
338s/.*//
358c\\        let dst_url = dst.to_string();'''
subprocess.run(['sed','-i',sed,'src/client/connect/http.rs'],cwd=O/'hyper-fork',check=True)
# files whose #115 Locations are those of the reformatted source, see locations.py
RF=['rustup','run','nightly-2025-03-01','rustfmt','--edition','2018','--config','max_width=120,use_small_heuristics=Max,imports_granularity=Crate']
FORMATTED=['body/body.rs','common/buf.rs','common/exec.rs','common/lazy.rs','error.rs','service/oneshot.rs','upgrade.rs']
for f in FORMATTED:
    q=O/'hyper-fork/src'/f; q.write_text(subprocess.run(RF,input=q.read_text(),capture_output=True,text=True,check=True).stdout)
PAD='''
#[doc(hidden)]
#[inline(never)]
pub fn __hlpad<const N: u32>(x: u64) -> u64 {
    let mut a = x;
%s    a
}
'''%''.join('    a = a.rotate_left(N).wrapping_mul(%d) ^ (a >> %d);\n'%(0x9e3779b97f4a7c15^(i*0x1000193),i%31+1) for i in range(240))
mods={ # name: (dir, file, path)
 'client_client':('client/client.rs','client::client'),'client_conn':('client/conn.rs','client::conn'),
 'connect_http':('client/connect/http.rs','client::connect::http'),'connect_dns':('client/connect/dns.rs','client::connect::dns'),
 'client_dispatch':('client/dispatch.rs','client::dispatch'),'client_pool':('client/pool.rs','client::pool'),
 'lazy':('common/lazy.rs','common::lazy'),'exec':('common/exec.rs','common::exec'),
 'h1_conn':('proto/h1/conn.rs','proto::h1::conn'),'h1_dispatch':('proto/h1/dispatch.rs','proto::h1::dispatch'),
 'h1_encode':('proto/h1/encode.rs','proto::h1::encode'),'h1_decode':('proto/h1/decode.rs','proto::h1::decode'),
 'h1_io':('proto/h1/io.rs','proto::h1::io'),'h1_role':('proto/h1/role.rs','proto::h1::role'),
 'h2_mod':('proto/h2/mod.rs','proto::h2'),'h2_client':('proto/h2/client.rs','proto::h2::client'),'h2_ping':('proto/h2/ping.rs','proto::h2::ping'),
 'oneshot':('service/oneshot.rs','service::oneshot'),'buf':('common/buf.rs','common::buf'),'body':('body/body.rs','body::body'),'herr':('error.rs','error')}
lib='\n#[doc(hidden)]\n#[allow(missing_docs)]\npub mod __pads {\n'
for n,(f,p) in mods.items():
    q=O/'hyper-fork/src'/f; q.write_text(q.read_text()+PAD.replace('#[doc(hidden)]','#[doc(hidden)]\n#[allow(missing_docs, unreachable_pub, dead_code)]'))
    lib+=f'    pub use crate::{p}::__hlpad as {n};\n'
q=O/'hyper-fork/src/lib.rs'; q.write_text(q.read_text()+lib+'}\n')
for f in ['client/connect/mod.rs','client/mod.rs','proto/mod.rs','proto/h1/mod.rs','proto/h2/mod.rs','common/mod.rs','service/mod.rs','body/mod.rs']:
    q=O/'hyper-fork/src'/f; t=q.read_text(); t=re.sub(r'(?m)^(\s*)mod (\w+);',r'\1pub(crate) mod \2;',t); q.write_text(t)
vend={'h2-0.3.26':{'h2_client':('client.rs','client'),'streams':('proto/streams/streams.rs','proto::streams::streams'),'prioritize':('proto/streams/prioritize.rs','proto::streams::prioritize'),'h2_conn':('proto/connection.rs','proto::connection'),'framed_write':('codec/framed_write.rs','codec::framed_write'),'framed_read':('codec/framed_read.rs','codec::framed_read'),'share':('share.rs','share'),'codec':('codec/mod.rs','codec'),'send':('proto/streams/send.rs','proto::streams::send'),'buffer':('proto/streams/buffer.rs','proto::streams::buffer'),'store':('proto/streams/store.rs','proto::streams::store'),'counts':('proto/streams/counts.rs','proto::streams::counts'),'settings':('proto/settings.rs','proto::settings'),'ping':('proto/ping_pong.rs','proto::ping_pong'),'recv':('proto/streams/recv.rs','proto::streams::recv'),'hserver':('server.rs','server')},
 'futures-util-0.3.31':{'map':('future/future/map.rs','future::future::map'),'fns':('fns.rs','fns'),'select':('future/select.rs','future::select'),'flatten':('future/try_future/try_flatten.rs','future::try_future::try_flatten'),'either':('future/either.rs','future::either'),'ready':('future/ready.rs','future::ready'),'fpoll':('future/poll_fn.rs','future::poll_fn')},
 'http-0.2.12':{'hmap':('header/map.rs','header::map'),'req':('request.rs','request'),'resp':('response.rs','response'),'uri':('uri/mod.rs','uri'),'scheme':('uri/scheme.rs','uri::scheme'),'auth':('uri/authority.rs','uri::authority'),'ext':('extensions.rs','extensions')},
 'futures-channel-0.3.34':{'fmpsc':('mpsc/mod.rs','mpsc'),'foneshot':('oneshot.rs','oneshot'),'fqueue':('mpsc/queue.rs','mpsc::queue')},
 'tokio-1.53.1':{'harness':('runtime/task/harness.rs','runtime::task::harness'),'tcore':('runtime/task/core.rs','runtime::task::core'),'raw':('runtime/task/raw.rs','runtime::task::raw'),'tlist':('runtime/task/list.rs','runtime::task::list'),'toneshot':('sync/oneshot.rs','sync::oneshot'),'chan':('sync/mpsc/chan.rs','sync::mpsc::chan'),'clist':('sync/mpsc/list.rs','sync::mpsc::list'),'spawn':('task/spawn.rs','task::spawn'),'socket':('net/tcp/socket.rs','net::tcp::socket'),'timeout':('time/timeout.rs','time::timeout'),'ct':('runtime/scheduler/current_thread/mod.rs','runtime::scheduler::current_thread'),'mth':('runtime/scheduler/multi_thread/handle.rs','runtime::scheduler::multi_thread::handle'),'ctxrt':('runtime/context/runtime.rs','runtime::context::runtime'),'park':('runtime/park.rs','runtime::park'),'sharded':('util/sharded_list.rs','util::sharded_list'),'cblock':('sync/mpsc/block.rs','sync::mpsc::block'),'iodrv':('runtime/io/driver.rs','runtime::io::driver'),'pollev':('io/poll_evented.rs','io::poll_evented')},
 'tokio-util-0.7.11':{'framed':('codec/framed_impl.rs','codec::framed_impl'),'ldel':('codec/length_delimited.rs','codec::length_delimited'),'pbuf':('util/poll_buf.rs','util::poll_buf')},
 'tokio-native-tls-0.3.1':{'root':('lib.rs','')},
 'native-tls-0.2.14':{'root':('lib.rs',''),'imp':('imp/openssl.rs','imp')},
 'openssl-0.10.73':{'ssl':('ssl/mod.rs','ssl'),'bio':('ssl/bio.rs','ssl::bio'),'sslerr':('ssl/error.rs','ssl::error'),'sslcon':('ssl/connector.rs','ssl::connector')}}
for c,ms in vend.items():
    d=O/c.rsplit('-',1)[0]; shutil.copytree(V/c,d)
    for f in('Cargo.lock','.cargo-ok','Cargo.toml.orig','.cargo_vcs_info.json','.cargo-checksum.json'): (d/f).unlink(missing_ok=True)
    lib='\n#[doc(hidden)]\n#[allow(missing_docs, unreachable_pub)]\npub mod __pads {\n'
    for n,(f,p) in ms.items():
        q=d/'src'/f; q.write_text(q.read_text()+PAD.replace('#[doc(hidden)]','#[doc(hidden)]\n#[allow(missing_docs, unreachable_pub, dead_code)]'))
        lib+=f'    pub use crate::{p}::__hlpad as {n};\n'.replace('crate::::','crate::')
    for q in list((d/'src').rglob('*.rs')):
        t=q.read_text(); t=re.sub(r'(?m)^(\s*)(?:pub\(super\) )?mod (\w+);',r'\1pub(crate) mod \2;',t); q.write_text(t)
    for q in [d/'src/lib.rs',d/'src/header/mod.rs']:
        if q.exists(): t=q.read_text(); t=re.sub(r'(?m)^(\s*)mod (\w+);',r'\1pub(crate) mod \2;',t); q.write_text(t)
    q=d/'src/lib.rs'; q.write_text(q.read_text()+lib+'}\n')
q=O/'hyper-tls-fork/src'
for f in('client.rs','stream.rs'): (q/f).write_text((q/f).read_text()+PAD.replace('#[doc(hidden)]','#[doc(hidden)]\n#[allow(missing_docs, unreachable_pub, dead_code)]'))
(q/'lib.rs').write_text((q/'lib.rs').read_text()+'\n#[doc(hidden)]\n#[allow(missing_docs)]\npub mod __pads {\n    pub use crate::client::__hlpad as tls_client;\n    pub use crate::stream::__hlpad as tls_stream;\n}\n')
(O/'cons/src').mkdir(parents=True); (O/'.cargo').mkdir(); (O/'src').mkdir()
(O/'.cargo/config.toml').write_text(f'[source.crates-io]\nreplace-with = "v"\n[source.v]\ndirectory = "{V}"\n')
D='''hyper = { version = "=0.14.16", features = ["client", "server", "http1", "http2", "tcp", "runtime", "stream"] }
h2 = "=0.3.26"
hyper-tls = "=0.5.0"
futures-util = { version = "=0.3.31", default-features = false }
tracing = { version = "=0.1.41", features = ["log"] }
log = { version = "=0.4.35", features = ["max_level_off"] }
tokio = { version = "=1.53.1", features = ["full"] }
tikv-jemallocator = "=0.6.0"
http = "=0.2.12"
futures-channel = "=0.3.34"
tokio-util = { version = "=0.7.11", features = ["codec"] }
tokio-native-tls = "=0.3.1"
native-tls = "=0.2.14"
openssl = "=0.10.73"
'''
(O/'Cargo.toml').write_text('[package]\nname = "hl_hf_probe"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\ncons = { path = "cons" }\n'+D+'''[profile.release]
lto = "thin"
overflow-checks = true
strip = "symbols"

[patch.crates-io]
hyper = { path = "hyper-fork" }
hyper-tls = { path = "hyper-tls-fork" }
h2 = { path = "h2" }
futures-util = { path = "futures-util" }
http = { path = "http" }
futures-channel = { path = "futures-channel" }
tokio = { path = "tokio" }
tokio-util = { path = "tokio-util" }
tokio-native-tls = { path = "tokio-native-tls" }
native-tls = { path = "native-tls" }
openssl = { path = "openssl" }
''')
(O/'cons/Cargo.toml').write_text('[package]\nname = "cons"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\n'+D)
(O/'src/main.rs').write_text('''#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { cons::drive(std::hint::black_box(std::env::args().count())); }
''')
shutil.copy(R/'research/work-items/RE-002-i3922-hyper-fork-cg17-extras/harness/Cargo.lock',O/'Cargo.lock')
# tokio-util 0.7.11: FramedRead::set_max_frame_size in #115 has no max_frame_len adjustment
q=O/'Cargo.lock'; t=q.read_text()
t=re.sub(r'(name = "tokio-util"\nversion = ")0\.7\.20("\nsource = "[^"]+"\nchecksum = ")[0-9a-f]+("\ndependencies = \[\n "bytes",\n "futures-core",\n "futures-sink",\n) "libc",\n',r'\g<1>0.7.11\g<2>9cf6b47b3771c49ac75ad09a6162f53ad4b8088b76ac60e8ec1455b31a189fe1\g<3>',t); q.write_text(t)
