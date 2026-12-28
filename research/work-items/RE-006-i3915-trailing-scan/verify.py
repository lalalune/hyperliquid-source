"""RE-006 (#3915). The stored-order scan of node #115, 0x591c1e0, run whole in
tools/x86_115.py on the world of RE-006-i3915-trailing-activation. Writes
vectors.tsv and checks the mutation controls. Nothing is executed natively.

  python3 -B research/work-items/RE-006-i3915-trailing-scan/verify.py          # check
  python3 -B research/work-items/RE-006-i3915-trailing-scan/verify.py --save   # rewrite
"""
import argparse,collections,hashlib,json,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import replay_scan as rs
import scan_scenarios as scenarios
r,x,require=rs.r,rs.x,rs.require

TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTORS=HERE/"vectors.tsv"
CASH=100_000_000
PROBES=("sell_follows","buy_follows","px_mode","px_exhausted","px_carry","waiting_sell","waiting_buy","notional_guard",
        "waiting_guard","one_sided","order","reduce_only","triggers")
# Jumps whose inversion must change the lines or stop the run.
NAMED=[
    (0x591c254,"one_sided","no best bid or no best ask (0x50eaf10): result 2^63, nothing changes"),
    (0x591c7bc,"triggers","value tag 2 takes the trigger arm"),
    (0x591c7c2,"triggers","trigger order with a parent (value +0x18 set) is skipped"),
    (0x591c7dd,"triggers","trigger kind byte (value +0xc9) 1 compares the other way"),
    (0x591c803,"sell_follows","value tag 1 takes the trailing arm"),
    (0x591c81e,"waiting_sell","best (value +0xd0) zero: the activation test"),
    (0x591c82f,"sell_follows","best moves only up for a sell and down for a buy"),
    (0x591c84c,"notional_guard","price times size above 0x1999999999999999 leaves best"),
    (0x591c8f2,"waiting_buy","activation not reached: skipped"),
    (0x591c913,"waiting_guard","the same guard before best is first set"),
    (0x591c869,"sell_follows","sell byte (value +0xb2)"),
    (0x591c881,"px_mode","mode byte (value +0xb8) nonzero: a price amount"),
    (0x591c89c,"px_exhausted","sell: best - amount must be above zero"),
    (0x591c944,"px_carry","buy: best + amount must not carry"),
    (0x591cb7d,"sell_follows","selected when the price reaches the trigger price"),
    (0x591cbab,"reduce_only","reduce-only (value +0xa0): the sort size comes from the position"),
]


# Static facts the README cites: the four stores of best (mov [rbp+0xd0], rbx),
# the calls of the scan and its twin, and the kind-10 release in 0x5913430.
STATIC=[(0x591c84e,"48899dd0000000"),(0x591c919,"48899dd0000000"),(0x591b8ae,"48899dd0000000"),
        (0x591b979,"48899dd0000000"),(0x59134fe,"4983fc0a"),(0x591351b,"48ffc8")]
CALLS=[(0x54d6d35,rs.SCAN),(0x54d1055,0x591b240),(0x58e247c,0x5913430),(0x58e28a9,0x5913430)]


def static_checks(image):
    for at,raw in STATIC:
        require(image.blob[image.offset(at):image.offset(at)+len(raw)//2].hex()==raw,f"bytes at {at:#x}")
    for at,to in CALLS:
        b=image.blob[image.offset(at):image.offset(at)+5]
        require(b[0]==0xe8 and at+5+int.from_bytes(b[1:],"little",signed=True)==to,f"call at {at:#x}")
    for f in (rs.SCAN,0x591b240):
        require(image.exact_fde(f)[1]-f==3987,f"FDE {f:#x}")


def run(image,case,patches=None):
    name,users,ops=case
    w=rs.ScanWorld(image,patches); w.build([r.USERS[c] for c in users],cash=CASH)
    lines=[f"scenario {name} {users} {CASH} 0"]
    for op in ops:
        lines.append("> "+op)
        try: lines.extend(w.transact(op))
        except Exception as e: raise RuntimeError(f"{name}: {op}: {e!r}") from e
    return w,lines


def fde_body(image,addr):
    start,end=image.exact_fde(addr)
    return image.blob[image.offset(start):image.offset(start)+end-start]


def inverted(image,at):
    op=image.blob[image.offset(at)]
    if 0x70<=op<=0x7f: return {at:op^1}
    second=image.blob[image.offset(at)+1]
    require(op==0x0f and 0x80<=second<=0x8f,f"not a conditional jump {at:#x}")
    return {at+1:second^1}


def is_jcc(image,a):
    b=image.blob[image.offset(a)]
    return 0x70<=b<=0x7f or (b==0x0f and 0x80<=image.blob[image.offset(a)+1]<=0x8f)


def mutations(image):
    cases={c[0]:c for c in scenarios.all_scenarios()}
    base={}; executed=set()
    for name in PROBES:
        w,base[name]=run(image,cases[name]); executed|=set(w.cache)
    def probe(patches):
        out={}
        for name in PROBES:
            try: _,lines=run(image,cases[name],patches)
            except Exception: out[name]="stops"; continue
            if lines!=base[name]: out[name]="differs"
        return out
    named=[]
    for at,name,why in NAMED:
        require(at in executed,f"named jump not executed {at:#x}")
        patch=inverted(image,at)  # outside the try: a non-jump address must fail, not count
        try: _,lines=run(image,cases[name],patch); changed=lines!=base[name]
        except Exception: changed=True
        require(changed,f"undetected {at:#x}")
        named.append(dict(at=hex(at),scenario=name,why=why))
    start,end=image.exact_fde(rs.SCAN)
    jumps=sorted(a for a in executed if start<=a<end and is_jcc(image,a))
    rows={hex(a):probe(inverted(image,a)) for a in jumps}
    one=dict(jumps=len(jumps),rows=rows,
             differs=sum(1 for v in rows.values() if "differs" in v.values()),
             stops_only=sum(1 for v in rows.values() if v and "differs" not in v.values()),
             unchanged=sorted(a for a,v in rows.items() if not v))
    print(hex(rs.SCAN),{k:v for k,v in one.items() if k not in ("rows","unchanged")},len(one["unchanged"]),"unchanged",flush=True)
    return dict(named=named,swept={hex(rs.SCAN):one})


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true")
    ap.add_argument("--no-mutations",action="store_true"); a=ap.parse_args()
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==TARGET,"node #115")
    static_checks(image)
    t=time.time(); out=[]; log=[]; steps=0; hit=set(); stubbed=collections.Counter(); ops=0
    for case in scenarios.all_scenarios():
        w,lines=run(image,case)
        out.extend(lines); steps+=w.steps; hit|=w.real.hit|{rs.SCAN,rs.ra.ACTIVATE}; ops+=len(case[2])
        stubbed.update(w.stubbed)
        log.append(f"{case[0]} {len(case[2])} operations {w.steps} instructions")
    for f in (rs.SCAN,0x50eaf10,0x4e190a0,0x5a01110,0x53ee570,0x58f1c20):
        require(f in hit,"%#x interpreted"%f)
    text="\n".join(out)+"\n"
    scans=[l for l in out if l.startswith("reply scan")]
    selected=sum(len(l.split())-5 for l in scans if l!="reply scan none")
    count=lambda p:sum(1 for l in out if l.startswith(p))
    print(len(out),"lines,",ops,"operations,",len(scans),"scans,",count("reply scan none"),"none,",selected,"selected,",
          count("> activate"),"activations,",steps,"instructions,",round(time.time()-t,1),"s")
    records=dict(sha256=TARGET,entries=[hex(rs.SCAN)],operations=ops,scans=len(scans),none=count("reply scan none"),
                 selected=selected,activations=count("> activate"),
                 instructions=steps,vectors=hashlib.sha256(text.encode()).hexdigest(),stubs=dict(sorted(stubbed.items())),
                 functions=len(hit),function_digest=hashlib.sha256("".join(f"{v:x}\n" for v in sorted(hit)).encode()).hexdigest(),
                 main=[dict(at=hex(f),size=len(fde_body(image,f)),sha256=hashlib.sha256(fde_body(image,f)).hexdigest())
                       for f in (rs.SCAN,)])
    if not a.no_mutations: records["mutations"]=mutations(image)
    body=json.dumps(records,indent=1,sort_keys=True)+"\n"
    if a.save:
        VECTORS.write_text(text, encoding="utf-8")
        if not a.no_mutations:
            (HERE/"records.json").write_text(body, encoding="utf-8")
            (HERE/"replay.log").write_text("\n".join(log)+"\n"+"\n".join(f"{v:#x}" for v in sorted(hit))+"\n", encoding="utf-8")
    else:
        require(VECTORS.read_text(encoding="utf-8")==text,"vector drift")
        if not a.no_mutations: require((HERE/"records.json").read_text(encoding="utf-8")==body,"record drift")
    print("ok",records["vectors"])


if __name__=="__main__":
    main()
