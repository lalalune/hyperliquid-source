"""RE-006 (#3915). Runs the spot sequences of scenarios.py whole through node
#115's placement 0x58fe4d0 and modify 0x555d440, then through their +0xb70
copies 0x58fabd0 and 0x555f0d0, and compares every line with vectors.tsv.
Then inverts, one at a time, each conditional jump that the sequences execute
in the functions of SWEEP. Nothing is executed natively.

  python3 -B research/work-items/RE-006-i3915-spot-builder-orders/verify.py          # check
  python3 -B research/work-items/RE-006-i3915-spot-builder-orders/verify.py --save   # rewrite vectors, records
"""
import argparse,hashlib,json,sys,time
from collections import Counter
from multiprocessing import Pool
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import scenarios
import replay_spot_builder as sb
x,require=sb.x,sb.require
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTORS=HERE/"vectors.tsv"; RECORDS=HERE/"records.json"
RUST=HERE.parents[2]/"src/exchange/tests/data/spot_builder_orders_115.tsv"
ORIGINALS={0x58fe4d0,0x5905cf0,0x555d440}; COPIES={0x58fabd0,0x590da50,0x555f0d0}; ENTRIES=ORIGINALS|COPIES
# Function -> executed jumps within these bounds are inverted: the part of the
# spot arm of `modify` that takes over the builder, the fee quote, the fee
# distribution and the credit of one user.
SWEEP={0x555d440:(0x555e637,0x555e706),0x3c16680:None,0x3c1ae50:None,0x3c1a250:None}
CASES=list(scenarios.all_scenarios())
IMAGE=x.load_image()
PROBES=[i for i,c in enumerate(CASES) if c[0].startswith(("credit_","modify_","taker_","maker_","both_"))]


def pair(i):
    w,lines=sb.run(IMAGE,CASES[i]); c,copy=sb.run(IMAGE,CASES[i],kind=sb.SpotBuilderCopy)
    executed=[a for f,b in SWEEP.items() for s,e in [b or IMAGE.fde(f)] for a in w.cache if s<=a<e]
    return lines,copy==lines,sorted(w.real.hit|ENTRIES&set(w.cache)),sorted(c.real.hit|ENTRIES&set(c.cache)),executed,w.steps


def jump(a):
    o=IMAGE.offset(a); b=IMAGE.blob
    return 0x70<=b[o]<=0x7f or (b[o]==0x0f and 0x80<=b[o+1]<=0x8f)


def invert(a):
    o=IMAGE.offset(a); b=IMAGE.blob; at=a if 0x70<=b[o]<=0x7f else a+1
    return {at:b[IMAGE.offset(at)]^1}


def outcome(a):
    """First probe whose lines change; else the first that stops; else None."""
    want=blocks(VECTORS.read_text()); stop=None
    for i in PROBES:
        try: lines=sb.run(IMAGE,CASES[i],invert(a))[1]
        except Exception: stop=stop or "stops "+CASES[i][0]; continue
        if lines!=want[i]: return hex(a),"differs "+CASES[i][0]
    return hex(a),stop


def blocks(text):
    out=[]
    for line in text.splitlines():
        if line.startswith("scenario "): out.append([])
        out[-1].append(line)
    return out


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true"); a=ap.parse_args()
    require(hashlib.sha256(IMAGE.blob).hexdigest()==TARGET,"node #115"); t=time.time()
    with Pool(8) as pool:
        got=pool.map(pair,range(len(CASES)),1)
        lines=[l for g in got for l in g[0]]; text="\n".join(lines)+"\n"
        if a.save: VECTORS.write_text(text); RUST.write_text(text)
        require(VECTORS.read_text()==text and RUST.read_text()==text,"vectors drift")
        require(all(g[1] for g in got),"the copies print the same lines")
        hit=set().union(*(g[2] for g in got)); copied=set().union(*(g[3] for g in got))
        require(ORIGINALS<=hit and not COPIES&hit,"originals"); require(COPIES<=copied and not ORIGINALS&copied,"copies")
        jumps=sorted(v for v in set().union(*(g[4] for g in got)) if jump(v))
        results=dict(pool.map(outcome,jumps,1))
    kinds=Counter(l.split()[0] for l in lines)
    sweep={hex(f):{} for f in SWEEP}
    for f,b in SWEEP.items():
        s,e=b or IMAGE.fde(f); rows={k:v for k,v in results.items() if s<=int(k,16)<e}
        sweep[hex(f)]=dict(jumps=len(rows),differs=sum((v or "").startswith("differs") for v in rows.values()),
            stops=sum((v or "").startswith("stops") for v in rows.values()),unchanged=[k for k,v in rows.items() if v is None])
        require(sweep[hex(f)]["differs"],"a detected jump in %#x"%f)
    record=dict(sha256=TARGET,sequences=len(CASES),operations=kinds[">"],lines=len(lines),fills=kinds["fill"],
        sides_with_a_builder=kinds["paid"],sides_paid=sum(l.startswith("paid") and not l.endswith("| -") for l in lines),
        credit_lines=kinds["credit"],replies=dict(sorted(Counter(" ".join(l.split()[1:3 if l.split()[1]!="ok" else 2]) for l in lines if l.startswith("reply")).items())),
        instructions=sum(g[5] for g in got),functions=len(hit),copy_sequences_equal=sum(g[1] for g in got),
        sweep=sweep,vectors=hashlib.sha256(text.encode()).hexdigest())
    if a.save: RECORDS.write_text(json.dumps(record,indent=1, sort_keys=True)+"\n")
    require(json.loads(RECORDS.read_text())==record,"records drift")
    print(json.dumps(record, sort_keys=True)); print("ok",record["vectors"],"%.0f s"%(time.time()-t))


if __name__=="__main__": main()
