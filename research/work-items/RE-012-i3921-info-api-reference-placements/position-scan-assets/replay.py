"""Static asset selection in the #115 position scan, from repository root."""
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
    (0x2f063f0, 0x2f0641b, "881fb96673612ba7f80343cb526554dd7d14969f0c92fe06a3baae56f503a3ee", 0x2f06411),
    (0x2f06668, 0x2f067e7, "ddc7c760e4c107ee9dddca231d8dc77ce297f2e7020e8576fbff60eb821fb98b", 0x2f06791),
    (0x2f0695b, 0x2f069bd, "4464b8f730f7a43b7928e948c85f9ef5e84a86c8447851f04c90017d653a2c9d", 0x2f069b4),
    (0x2f06acf, 0x2f06ad9, "ac403293a77c28fd575ed24386966b2416f8588e37a9abf11acc688bc393b3fc", 0x2f06ad3),
])
data = target.read_bytes()
magic, = struct.unpack_from("<Q", data, 0x2f066b0 - 4096)
factor, = struct.unpack_from("<I", data, 0x2f066c5 - 4096)
assert magic * factor - (1 << 75) == 432 < 2048
print(hex(magic), factor)
slot, = [s for s in run("readelf","-rW",target).splitlines() if s.startswith("00000000064df830 ")]
assert slot.split()[-2:] == ["R_X86_64_RELATIVE", "1680c10"]
print(slot)
table = struct.unpack_from("<256d",data,0x6426a0)
asset = pathlib.Path("src/info-api/src/position/asset.rs")
for f in [asset, src/"lib.rs", src/"base.rs"]:
    print(f, sha(f.read_bytes()))

# Synthetic records, with distinguishable neighboring bytes.
records = bytearray([255]) * 320000
for i in range(10000):
    records[32*i+29] = i % 13

def expected(key, group, count, q, mode, adj, eager=False):
    if adj < 0:
        return "adj"
    hi = (key * magic) >> 64
    quotient = hi >> 11
    rem = key - quotient * factor
    invalid = rem >= count or quotient != group
    if eager and invalid:
        return "asset"
    if mode < 2:  # empty or terminating tag
        return "none"
    if q:
        if invalid:
            return "asset"
        exponent = records[(rem << 5) + 0x1d]
        norm = abs(q) / table[exponent]
    if mode == 3:
        return "word"
    if not q:
        return "none"
    # helper result chosen for positive candidate on either sign
    candidate = (-1. if q > 0 else 1.) / ((.5 - (1 if q > 0 else -1)) * norm)
    return str(struct.unpack("<Q", struct.pack("<d", candidate))[0])

cases = {}
for key in [0,1,9999,10000,10001,19999,20000,2**32-1,2**63,2**64-1]:
    group, idx = divmod(key,10000)
    for args in itertools.product([group,group^1],[idx,idx+1],[-2**63,-1,0,1,2**62],range(4),[-1,0]):
        cases[key,*args] = expected(key,*args)
print("class counts",collections.Counter(v if not v.isdigit() else "some" for v in cases.values()))
print("eager check mismatches", sum(expected(*k,eager=True)!=v for k,v in cases.items()))
driver = """
use node115_risk_candidate_scan::{Row,Stop};
use asset::{ScanInputs,PositionScanStop as End};
fn main() {
    let mut records = vec![[255u8;32];10000];
    for (i,r) in records.iter_mut().enumerate() {r[29]=(i%13) as u8;}
    for line in std::io::stdin().lines() {
        let line=line.unwrap();
        let mut parts=line.split_whitespace();
        let mut next=|| parts.next().unwrap();
        let key=next().parse().unwrap();
        let group=next().parse().unwrap();
        let n:usize=next().parse().unwrap();
        let q:i64=next().parse().unwrap();
        let mode:u8=next().parse().unwrap();
        let adjustment=next().parse().unwrap();
        let inputs=ScanInputs{helper_result:if q>0 {-1000000} else {1000000},
            incoming_r8:0,adjustment,held:0,quantity:q};
        let row=Row{tag:if mode==1 {2} else {0},lower:0,upper:0,
            word_10:if mode==3 {-1} else {0},byte_18:1};
        let rows=[row];
        match asset::scan_position(&rows[..usize::from(mode!=0)],inputs,key,group,&records[..n]) {
            Err(End::Asset)=>println!("asset"),
            Err(End::NegativeAdjustment)=>println!("adj"),
            Err(End::Row(Stop::NegativeWord))=>println!("word"),
            Err(e)=>panic!("{e:?}"),
            Ok(None)=>println!("none"),
            Ok(Some(x))=>println!("{}",x.to_bits()),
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
