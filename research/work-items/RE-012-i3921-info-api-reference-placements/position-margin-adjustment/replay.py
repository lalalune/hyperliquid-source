"""Run from root. Static target, synthetic rows, independent Rust only."""
import collections
import itertools
import pathlib
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "position-scan-base"))
from replay import inspect_target, run, sha, src, target

inspect_target([
    (0x2f063f0,0x2f0641b,"881fb96673612ba7f80343cb526554dd7d14969f0c92fe06a3baae56f503a3ee",0x2f06401),
    (0x2f065d6,0x2f06693,"6a85146d3ca5a5e3076b951c06c9d63d95190381548cdcc6679dc639bf54dd9c",0x2f065ed),
    (0x38b54b0,0x38b55f3,"e2a38bc8106d8f383df9a66180c06f9a138e0bfb8235cde403971c2427736f4a",0x38b55ad),
    (0x3cd80d0,0x3cd8292,"b8332f78b660b2e691168968bb52c36f87b136594b368ac2576a82d056332c6a",0x3cd81e8),
    (0x4550ee0,0x4550fc4,"abc9154757cda13d6ece0c8ab302775315a91c2d764ffcf666a8cedf0a628eb8",0x4550f79),
])
frames = run("readelf","-wf",target).splitlines()
for bounds in ["38b54b0..00000000038b55f3","3cd80d0..0000000003cd8292",
               "4550ee0..0000000004550fc4","35c14a0..00000000035c1a35"]:
    print(next(s for s in frames if "pc=000000000"+bounds in s))
margin = pathlib.Path("src/info-api/src/position/margin.rs")
leaf = pathlib.Path("src/node115-margin-range/margin-leaf-a/src/lib.rs")
for f in [margin,leaf,src/"lib.rs"]:
    print(f,sha(f.read_bytes()))

sign = 1<<63
def oracle(held, key, scale, word, exclusive=False):
    neg = (-held) % (2*sign)
    n = held % (2*sign) if neg & sign else neg
    rows = [(1,2,1),(key,scale,word)]
    for i in [1,0]:
        k,b,c = rows[i]
        if k > n or (exclusive and k == n):
            continue
        if not b:
            return "div"
        width = 64 if n>>32 else 32
        q = divmod(n % (1<<width),b+b)[0]
        diff = (q-c) % (2*sign)
        return f"{i} 0 true" if diff > q else f"{i} {diff} false"
    return "empty"

keys = [2,3,2**32-1,2**32,2**32+1,sign-1,sign,sign+1]
values = sorted({v for k in keys+[0] for d in [-1,0,1] for v in [k+d,-k+d] if -sign<=v<sign})
cases = {t:oracle(*t) for t in itertools.product(values,keys,[0,1,2,127,128,255],
          [0,1,2,2**31,sign//2-1,sign//2,sign,2*sign-1])}
wrong = sum(oracle(*k,exclusive=True)!=v for k,v in cases.items())
assert wrong
print("exclusive mismatches",wrong,collections.Counter(v.split()[-1] for v in cases.values()))
driver = r"""
use margin::{position_margin,MarginStop};
use node115_risk_candidate_scan::Row;
fn main(){
    for line in std::io::stdin().lines(){
        let line=line.unwrap();
        let mut fields=line.split_whitespace();
        let n:i64=fields.next().unwrap().parse().unwrap();
        let k=fields.next().unwrap().parse().unwrap();
        let b=fields.next().unwrap().parse().unwrap();
        let c:u64=fields.next().unwrap().parse().unwrap();
        let rows=[Row{tag:1,lower:1,upper:k,word_10:1,byte_18:2},
                  Row{tag:0,lower:k,upper:0,word_10:c as i64,byte_18:b}];
        match position_margin(&rows,n) {
            Err(MarginStop::NoTier)=>println!("empty"),
            Err(MarginStop::ZeroScale)=>println!("div"),
            Err(e)=>panic!("{e:?}"),
            Ok(r)=>{
                let row=rows[r.tier];
                let mut count=0;
                let amount=leaf::margin_leaf_a(n.unsigned_abs(),row.byte_18,row.word_10 as u64,||count+=1).unwrap();
                assert_eq!((amount,count),(r.amount as u64,u8::from(r.borrowed)));
                println!("{} {} {}",r.tier,r.amount,r.borrowed)
            }
        }
    }
}
"""
stdin = "".join(" ".join(map(str,k))+"\n" for k in cases)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    root = pathlib.Path(tmp)
    main = root/"main.rs"
    main.write_text(f'#[path="{margin.resolve()}"] mod margin;\n'+driver, encoding="utf-8")
    for opt in ["0","3"]:
        flags = ["rustc","-C","opt-level="+opt]
        links = []
        for name,path,edition in [("leaf",leaf,"2024"),("node115_risk_candidate_scan",src/"lib.rs","2021")]:
            lib = root/f"lib{name}.rlib"
            subprocess.run(flags+["--edition="+edition,"--crate-name="+name,"--crate-type=rlib",path,"-o",lib],check=True)
            links += ["--extern",f"{name}={lib}"]
        exe = root/"check"
        subprocess.run(flags+["--edition=2021",main,*links,"-o",exe],check=True)
        got = subprocess.check_output([exe],input=stdin,text=True).splitlines()
        assert got == list(cases.values())
        print("opt",opt,"matched",len(got),"of",len(cases),sha("\n".join(got).encode()))
