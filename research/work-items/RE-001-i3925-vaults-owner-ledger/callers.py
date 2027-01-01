"""xref115: whole-binary references to #115 addresses (static). import or run: python3 callers.py HEX... (needs make fde-index and numpy)
Scans every rel32 in .text, confirms by decoding the containing FDE, follows RELATIVE slots (GOT, .data.rel.ro)."""
import bisect, glob, json, struct, sys, os, pickle
from pathlib import Path
import numpy as np, capstone

def _strict_object_pairs_263_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


ROOT=Path(__file__).resolve().parents[3]
B=(ROOT/"artifacts/node/115/hl-node").read_bytes()
def sections():
    off,=struct.unpack_from("<Q",B,40); es,n,si=struct.unpack_from("<HHH",B,58); out=[]
    for i in range(n): out.append(struct.unpack_from("<IIQQQQIIQQ",B,off+i*es))
    so=out[si][4]; r={}
    for s in out: nm=B[so+s[0]:B.index(b"\0",so+s[0])].decode(); r[nm]=dict(va=s[3],off=s[4],size=s[5],type=s[1])
    return r
S=sections()
def sec(va):
    for n,s in S.items():
        if s["va"] and s["va"]<=va<s["va"]+s["size"]: return n
def read(va,n):
    s=S[sec(va)]; o=s["off"]+va-s["va"]; return B[o:o+n]
_fde=[]
for l in open(ROOT/"work/index/node-115-fde.tsv"):
    f=l.rstrip("\n").split("\t")
    try: _fde.append((int(f[0],16),int(f[1],16)))
    except ValueError: pass
_fde.sort(); ST=[a for a,_ in _fde]; END=dict(_fde)
def fde(va):
    i=bisect.bisect_right(ST,va)-1
    return (_fde[i] if i>=0 and va<_fde[i][1] else None)
_W=None
def windows():
    global _W
    if _W is None:
        _W=[]
        for p in [ROOT/"research/byte-windows.json"]+sorted((ROOT/"research/byte-windows").glob("*.json")):
            _W+= [w for w in json.load(open(p), object_pairs_hook=_strict_object_pairs_263_2304).get("windows",[]) if w.get("target")=="node115"]
        _W.sort(key=lambda w:w["start"])
    return _W
_WS=None
def win(va):
    global _WS
    w=windows()
    if _WS is None: _WS=[x["start"] for x in w]
    i=bisect.bisect_right(_WS,va)-1
    return w[i] if i>=0 and va<w[i]["end"] else None
r=S[".rela.dyn"]; a=np.frombuffer(B,dtype="<i8",count=r["size"]//8,offset=r["off"]).reshape(-1,3)
a=a[(a[:,1]&0xffffffff)==8]; SLOT=dict(zip(a[:,0].tolist(),a[:,2].tolist()))
REV={}
for k,v in SLOT.items(): REV.setdefault(v,[]).append(k)
T=S[".text"]; tb=np.frombuffer(B,dtype=np.uint8,count=T["size"],offset=T["off"])
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
_D={}
def insns(f):
    if f not in _D: _D[f]=[(p,n,m,o) for p,n,m,o in cs.disasm_lite(read(f[0],f[1]-f[0]),f[0])]
    return _D[f]
def scan(targets):
    """{dest:[offset of rel32]} raw candidates"""
    t=np.array(sorted(targets),dtype=np.int64); out={int(x):[] for x in t}
    for al in range(4):
        n=(len(tb)-al)//4
        d=np.frombuffer(tb[al:al+4*n].tobytes(),dtype="<i4").astype(np.int64)
        va=T["va"]+al+4*np.arange(n,dtype=np.int64); dst=va+4+d
        i=np.clip(np.searchsorted(t,dst),0,len(t)-1); h=t[i]==dst
        for x,y in zip(va[h].tolist(),dst[h].tolist()): out[y].append(x)
    return out
def refs(targets):
    """{target:[(pc,mnem,op,fde,via slot or None)]}, plus data slots"""
    targets=set(targets); via={}
    for t in targets:
        for s in REV.get(t,[]): via[s]=t
    raw=scan(targets|set(via)); res={t:[] for t in targets}
    for d,ps in raw.items():
        for p in ps:
            f=fde(p)
            if not f: res[via.get(d,d)].append((p,"?","no-fde",None,d if d in via else None)); continue
            for pc,n,m,o in insns(f):
                if pc<p<pc+n and p+4<=pc+n and ("[rip" in o or m[0]=="j" or m=="call"):
                    res[via.get(d,d)].append((pc,m,o,f,d if d in via else None)); break
    return res,{t:REV.get(t,[]) for t in targets}
def who(f):
    if not f: return "-"
    w=win(f[0]); return (w["component"]+"|"+str((w.get("dependency") or "") if not isinstance(w.get("dependency"),dict) else w["dependency"].get("name"))+"|"+w["label"][:90]) if w else "UNREGISTERED"
if __name__=="__main__":
    ts=[int(x,16) for x in sys.argv[1:]]; R,D=refs(ts)
    for t in ts:
        print(hex(t),"size",END.get(t,t)-t,who(fde(t)),"slots",[hex(s)+":"+str(sec(s)) for s in D[t]][:8])
        for pc,m,o,f,v in R[t][:30]: print("   ",hex(pc),m,(o if v is None else "via "+hex(v)),"in",hex(f[0]) if f else None,f[1]-f[0] if f else "",who(f))
