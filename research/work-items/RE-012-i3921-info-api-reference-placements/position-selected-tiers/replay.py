"""Selector result to position price, offline static model."""
import collections
import itertools
import pathlib
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "position-scan-base"))
from replay import inspect_target, run, sha, src, target

inspect_target([
    (0x3c43150, 0x3c432f4, "a4854157cc006779c4207eacafc063d1b2364e74928449ec793974f7ba3abc1f", 0x3c43150),
    (0x2f0641b, 0x2f06479, "2e1ff4835f8bfbcbad27f5acfb834f03c9b2ff75518eb416807f31eba1f8692c", 0x2f0641b),
    (0x2f065c1, 0x2f065d6, "134af6d2f75ca0cd3566b666ea046a08be494ba34060889914656bb79187bf58", 0x2f065c1),
    (0x2f0681b, 0x2f068e7, "d796858ff8da1a33b5fa620d7828a9a711114eab73e3b3179fd461a954721da4", 0x2f0681b),
])
print(next(l for l in run("readelf","-wf",target).splitlines()
           if "pc=0000000003c43150..0000000003c432f4" in l))
slot, = [s for s in run("readelf","-rW",target).splitlines() if s.startswith("00000000064e6dc0 ")]
assert slot.split()[-2:] == ["R_X86_64_RELATIVE","3c43150"]
print(slot)
asset = pathlib.Path("src/info-api/src/position/asset.rs")
desc = asset.with_name("descriptor.rs")
for f in [asset,desc,src/"lib.rs",src/"tree.rs",src/"rows.rs"]:
    print(f,sha(f.read_bytes()))
data = target.read_bytes()
unit, = struct.unpack_from("<d",data,0x4599a0)
powers = struct.unpack_from("<256d",data,0x6426a0)
assert unit == 1000000

def oracle(mode, bound, q, exponent, invalid, adjustment, word, strict=False):
    if mode == 3:
        return "snapshot"
    if adjustment < 0:
        return "adjustment"
    if mode == 2:
        return "none"
    if q and invalid:
        return "asset"
    for index, (low, add) in enumerate([(0,0),(bound,word)]):
        if add < 0:
            return "negative"
        if not q:
            continue
        size = abs(q)/powers[exponent]
        numerator = ((-1000000 if q>0 else 3000000)+add)/unit
        value = numerator / ((-0.5 if q>0 else 1.5)*size)
        if not 0 < value <= 1e15 or size*value < low/unit:
            continue
        if not index and (size*value > bound/unit or (strict and size*value == bound/unit)):
            continue
        return str(struct.unpack("<Q",struct.pack("<d",value))[0])
    return "none"

cases = {k:oracle(*k) for k in itertools.product(range(4),[1,1999999,2000000,2000001],
         [-10,0,1,100],[0,2,20],[0,1],[-1,0],[-1,100000])}
print("classes",collections.Counter("hit" if v.isdigit() else v for v in cases.values()))
print("strict upper errors",sum(oracle(*k,strict=True)!=v for k,v in cases.items()))
driver = f'#[path="{desc.resolve()}"] mod descriptor;\n'+r"""
use asset::{ScanInputs,PositionScanStop,scan_position};
use descriptor::{scan_selected_tiers,TierScanStop};
fn main() {
    for line in std::io::stdin().lines() {
        let v:Vec<i64> = line.unwrap().split_whitespace().map(|x|x.parse().unwrap()).collect();
        let [mode,bound,q,exp,invalid,adjustment,word]:[i64;7]=v.try_into().unwrap();
        let header:[u64;4]=match mode {
            0=>[3,88,2,2],
            1=>[1<<63,88,0,2],
            2=>[1<<63,0,0,0],
            _=>[4,88,0,2],
        };
        let descriptor:Vec<_>=header.into_iter().flat_map(u64::to_le_bytes).collect();
        let mut bytes=vec![0u8;if mode==1 {0x1c8} else {120}];
        if mode==1 {bytes[0x1c2]=2;}
        for (i,(k,w)) in [(0i64,0i64),(bound,word)].into_iter().enumerate() {
            let (key,val)=if mode==1 {(0x168+8*i,32*i)} else {
                let start=(2+i)%3*40;
                (start,start+8)
            };
            bytes[key..key+8].copy_from_slice(&k.to_le_bytes());
            bytes[val+16..val+24].copy_from_slice(&w.to_le_bytes());
            bytes[val+24]=1;
        }
        let mut record=[0;32];
        record[29]=exp as u8;
        let inputs=ScanInputs{helper_result:if q>0{-1000000}else{3000000},
            adjustment,quantity:q,incoming_r8:0,held:0};
        let result=scan_selected_tiers([1,0,77,33],|addr|match addr{
            77=>Some(&descriptor),88=>Some(&bytes),_=>None
        },inputs,10000,1+invalid as u64,&[record]);
        match result {
            Ok(Some(price))=>println!("{}",price.to_bits()),
            Ok(None)=>println!("none"),
            Err(TierScanStop::Snapshot)=>println!("snapshot"),
            Err(TierScanStop::Scan(PositionScanStop::Asset))=>println!("asset"),
            Err(TierScanStop::Scan(PositionScanStop::NegativeAdjustment))=>println!("adjustment"),
            Err(TierScanStop::Scan(PositionScanStop::Row(node115_risk_candidate_scan::Stop::NegativeWord)))=>println!("negative"),
            Err(e)=>panic!("{e:?}"),
        }
    }
}
"""
stdin = "".join(" ".join(map(str,k))+"\n" for k in cases)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    root = pathlib.Path(tmp)
    main = root/"main.rs"
    main.write_text(f'#[path="{asset.resolve()}"] mod asset;\n'+driver, encoding="utf-8")
    for opt in ["0","3"]:
        flags = ["rustc","--edition=2021","-C","opt-level="+opt]
        lib = root/"libnode115_risk_candidate_scan.rlib"
        exe = root/"check"
        subprocess.run(flags+["--crate-name=node115_risk_candidate_scan","--crate-type=rlib",src/"lib.rs","-o",lib],check=True)
        subprocess.run(flags+[main,"--extern",f"node115_risk_candidate_scan={lib}","-o",exe],check=True)
        got = subprocess.check_output([exe],input=stdin,text=True).splitlines()
        assert got == list(cases.values())
        print("opt",opt,"matched",len(got),"of",len(cases),sha("\n".join(got).encode()))
