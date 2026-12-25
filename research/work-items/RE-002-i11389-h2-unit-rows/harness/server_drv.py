"""server_drv.py HARNESS H2_UNITS "PADDED" : axum server consumer; only the PADDED modules leave the common unit"""
import sys,os
from pathlib import Path
harness,h2_units,padded=Path(sys.argv[1]),sys.argv[2],sys.argv[3].split()
PADS=int(os.environ.get("PADS","36")); RV=int(os.environ.get("RV","600"))
STD=dict(box="Box<F<N>>",pin="std::pin::Pin<F<N>>",vec="Vec<F<N>>",arc="std::sync::Arc<F<N>>",opt="Option<F<N>>",vd="std::collections::VecDeque<F<N>>",bt="std::collections::BTreeMap<F<N>, u8>",hm="std::collections::HashMap<F<N>, u8>")
HEAD=open(os.environ["HEAD"]).read()
entries=["own::<0>"]
for m in padded:
    p,_,n=m.partition(".")
    if p in ("h2","hy","to","ht","tw","ax","ac","fc"): entries+=["%s::__pads::%s::<%d>"%(dict(h2="h2",hy="hyper",to="tokio",ht="http",tw="tower",ax="axum",ac="axum_core",fc="futures_channel")[p],n,i) for i in range(PADS)]
    elif p=="st": entries+=["<%s as Big>::big"%STD[n].replace("F<N>","F<%d>"%i) for i in range(PADS)]
    elif m=="rawvec": entries+=["rv::<%d>"%i for i in range(1,RV)]
    elif m=="rawtable": entries+=["rt::<%d>"%i for i in range(1,int(os.environ.get("RT","120")))]
    elif m=="user": entries+=["pd::own::<%d>"%i for i in range(PADS)]
    else: raise SystemExit("unknown "+m)
body="    let mut a = x;\n"+"".join("    a = a.rotate_left(N).wrapping_mul(%d) ^ (a >> %d);\n"%(0x9e3779b97f4a7c15^(i*0x1000193),i%31+1) for i in range(240))+"    a\n}\n"
out=HEAD+"pub static PADS: &[fn(u64) -> u64] = &["+",".join(entries)+"];\n"
out+="#[inline(never)]\nfn own<const N: u32>(x: u64) -> u64 { x ^ N as u64 }\nmod pd {\n#[inline(never)]\npub fn own<const N: u32>(x: u64) -> u64 {\n"+body+"}\n"
out+="""mod rvm {
#[inline(never)]
pub fn rv<const K: usize>(x: u64) -> u64 {
    let mut v: Vec<[u8; K]> = Vec::with_capacity(x as usize);
    v.push([x as u8; K]);
    v.reserve(x as usize & 7);
    v.shrink_to_fit();
    std::hint::black_box(&v).len() as u64
}
}
use rvm::rv;
mod rtm {
#[inline(never)]
pub fn rt<const K: usize>(x: u64) -> u64 {
    let mut m: std::collections::HashMap<[u8; K], u8> = std::collections::HashMap::new();
    m.insert([x as u8; K], 1);
    m.remove(&[(x >> 8) as u8; K]);
    std::hint::black_box(&m).len() as u64
}
}
use rtm::rt;
"""
out+="pub struct F<const N: u32>;\ntrait Big { fn big(x: u64) -> u64; }\n"
for m in padded:
    if m.startswith("st."): out+="impl<const N: u32> Big for %s {\n#[inline(never)]\nfn big(x: u64) -> u64 {\n%s}\n"%(STD[m[3:]],body)
(harness/"cons/src/lib.rs").write_text(out)
units=len(padded)+1+int(os.environ.get("XU","0"))
t=harness/"Cargo.toml"
t.write_text(t.read_text()+"".join("[profile.release.package.%s]\ncodegen-units = %s\n"%r for r in (("cons",units),("h2",h2_units))))
