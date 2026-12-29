"""Static #115 caller model, with independently compiled Rust as subject."""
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
    (0x2c7fd80,0x2c801d5,"247762fe13ebb9751cdc8da14f19fded2800336eb1927ff5c519cb2f8f59ea8e",0x2c80132),
    (0x2c80380,0x2c8041e,"710307875fa69e5a5aaf2c4381d194c1a459850366722c1b87597152a7e7ad14",0x2c80402),
    (0x2f063f0,0x2f06439,"772501b437c5a3dcb06cf4c63fe43f510590589b859286e9f44c7b8e636b731a",0x2f06412),
    (0x2f065d6,0x2f06693,"6a85146d3ca5a5e3076b951c06c9d63d95190381548cdcc6679dc639bf54dd9c",0x2f065de),
    (0x2f06693,0x2f068e7,"f0ff787228adb283577fe50a8f813cd15cf9ad15aa9152ca12b6ed2f08ba7171",0x2f06805),
])
position = pathlib.Path("src/info-api/src/position.rs")
for f in [position,*sorted(position.with_suffix("").glob("*.rs")),*sorted(src.glob("*.rs"))]:
    print(f,sha(f.read_bytes()))
data=target.read_bytes()
powers=struct.unpack_from("<256d",data,0x6426a0)
unit,=struct.unpack_from("<d",data,0x4599a0)
assert unit==1000000
m=1<<63
def clamp(n):
    return min(m-1,max(-m,n))

def oracle(mode,q,mark,entry,div,storage,exp,delta,mutant=""):
    if not q:
        return "flat"
    if storage==5:
        return "MarkIndex"
    p=q*mark
    if mark<0 or p!=clamp(p):
        return "MarkOrProduct"
    if entry<0:
        return "EntrySign"
    pnl=p-entry if q>0 else p+entry
    if clamp(pnl)!=pnl:
        return "Subtraction"
    if entry>=abs(q) and (exp>6 or storage==4):
        return "EntryAsset"
    if not div:
        return "ZeroDivisor"
    balance=abs(p)//div
    if mode==1:
        if clamp(p+delta)!=p+delta:
            return "BalanceOverflow"
        balance=max(0,p+delta)
    prefix=f"{p} {balance}"
    if storage==0:
        return prefix+" skip"
    if storage==3:
        return "snapshot"
    if storage==4:
        return "asset"
    n=abs(q if mutant=="size" else p)
    tier=int(n>=2000000)
    quotient=n//[2,8][tier]
    deduction=300000*tier
    margin=max(0,quotient-deduction)
    prefix+=f" {tier} {margin} {int(quotient<deduction)}"
    r8=250000 if mode==0 or mutant=="r8" else 0
    base=clamp(-100000+r8+(0 if mutant=="omit" else margin))
    size=abs(q)/powers[exp]
    for i,rate in enumerate([0.5,0.125]):
        top=float(clamp(clamp(base+i*300000)-p))/unit
        price=top/((rate+(1 if q<0 else -1))*size)
        if not 0<price<=1e15:
            continue
        if (i==0 and size*price<=2) or (i==1 and size*price>=2):
            return prefix+" "+str(struct.unpack("<Q",struct.pack("<d",price))[0])
    return prefix+" none"

cases={k:oracle(*k) for k in itertools.product([0,1,2],[-10,-1,0,1,10],
       [0,199999,200000,200001,2000000,4000000],[0,1,17],[0,3],range(6),[0,2,7],[123456])}
for q,mark,entry in [(-m,1,0),(m-1,1,0),(m-1,2,0),(2,-1,0),(10,2,-1),
                     (1,1<<32,0),(-1,(1<<32)-1,0),(2,1<<62,0)]:
    for mode,storage,delta in itertools.product([0,1],range(3),[-m,m-1]):
        k=(mode,q,mark,entry,7,storage,0,delta)
        cases[k]=oracle(*k)
print(collections.Counter("price" if v.count(" ")==5 and v[-1].isdigit() else
      v.split()[-1] for v in cases.values()))
for mutant in ["size","r8","omit"]:
    errors=sum(oracle(*k,mutant)!=v for k,v in cases.items())
    assert errors
    print(mutant,errors)
driver=r"""
mod position;
use position::{project_position_scan,CallerStop,TierScanStop,PositionScanStop};
fn main(){
    for line in std::io::stdin().lines(){
        let fields:Vec<i64>=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect();
        let [mode,q,mark,entry,div,storage,exp,delta]:[i64;8]=fields.try_into().unwrap();
        let mut p=[0xa5;60];
        for (i,value) in [(0,mode),(4,div),(56,303)]{
            p[i..i+4].copy_from_slice(&(value as u32).to_le_bytes());
        }
        for (i,value) in [(8,delta),(16,q),(48,entry)]{
            p[i..i+8].copy_from_slice(&value.to_le_bytes());
        }
        let mut marks=[[0xff;96];2];
        marks[1][32..40].copy_from_slice(&mark.to_le_bytes());
        let mut assets=[[0xff;32];2];
        assets[1][29]=exp as u8;
        let tree=storage==2;
        let header:[u64;4]=if tree {[1<<63,88,0,2]} else {[3,88,2,2]};
        let desc:Vec<u8>=header.into_iter().flat_map(u64::to_le_bytes).collect();
        let mut rows=vec![0; if tree {0x1c8} else {120}];
        if tree {rows[0x1c2]=2;}
        for i in 0..2usize {
            let slot=(2+i)%3*40;
            let (k,v)=if tree {(0x168+i*8,i*32)} else {(slot,slot+8)};
            rows[k..k+8].copy_from_slice(&(2000000*i as u64).to_le_bytes());
            rows[v+16..v+24].copy_from_slice(&(300000*i as u64).to_le_bytes());
            rows[v+24]=[1,4][i];
        }
        let result=project_position_scan(&p,if storage==5 {10002} else {10001},
            if storage==4 {2} else {1},&marks,&assets,(storage!=0).then_some((-100000,250000)),
            |key|{assert_eq!(key,303);assert_ne!(storage,0);[0,1,77,3]},
            |addr|match addr{77 if storage!=3=>Some(&desc),88=>Some(&rows),_=>None});
        match result {
            Ok(None)=>println!("flat"),
            Err(CallerStop::Tier(TierScanStop::Snapshot))=>println!("snapshot"),
            Err(CallerStop::Tier(TierScanStop::Scan(PositionScanStop::Asset)))=>println!("asset"),
            Err(e)=>println!("{e:?}"),
            Ok(Some(r))=>{
                print!("{} {} ",r.product,r.balance);
                if let Some(a)=r.margin{
                    println!("{} {} {} {}",a.tier,a.amount,u8::from(a.borrowed),
                        r.price.map_or("none".to_string(),|x|x.to_bits().to_string()));
                } else {assert!(r.price.is_none());println!("skip");}
            }
        }
    }
}
"""
stdin="".join(" ".join(map(str,k))+"\n" for k in cases)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    root=pathlib.Path(tmp)
    for f in [position,position.with_suffix("")]:
        (root/f.name).symlink_to(f.resolve())
    main=root/"main.rs"
    main.write_text(driver, encoding="utf-8")
    for opt in ["0","3"]:
        flags=["rustc","--edition=2021","-C","opt-level="+opt]
        lib=root/"libnode115_risk_candidate_scan.rlib"
        exe=root/"check"
        subprocess.run(flags+["--crate-name=node115_risk_candidate_scan","--crate-type=rlib",src/"lib.rs","-o",lib],check=True)
        subprocess.run(flags+[main,"-Adead_code","-Aunused_imports","--extern",f"node115_risk_candidate_scan={lib}","-o",exe],check=True)
        got=subprocess.check_output([exe],input=stdin,text=True).splitlines()
        assert len(got)==len(cases)
        for actual,(k,expected) in zip(got,cases.items()):
            assert actual==expected,(k,actual,expected)
        print("opt",opt,"matched",len(got),"of",len(cases),sha("\n".join(got).encode()))
