"""RE-006 (#3915). A spot `modify` with a trigger order, through node #115's
0x555d440 and its +0xb70 copy 0x555f0d0, run whole in tools/x86_115.py. Writes
vectors.tsv and checks the controls. Nothing is executed natively.

  python3 -B research/work-items/RE-006-i3915-spot-trigger-modify/verify.py          # check
  python3 -B research/work-items/RE-006-i3915-spot-trigger-modify/verify.py --save   # rewrite

The world and the operations are those of RE-006-i3915-spot-builder-orders. In
`modify` the TIF field may also be t<trigger price>/<market>/<kind>, the trigger
form of the order lane (RE-006-i3915-trigger-modify). A 0x104 reply is followed
by the operation name at +8 of the result."""
import argparse,hashlib,importlib.util,json,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
BASE=HERE.parent/"RE-006-i3915-spot-builder-orders"
sys.path.insert(0,str(BASE))
import replay_spot_builder as sb
spec=importlib.util.spec_from_file_location("spot_builder_scenarios",BASE/"scenarios.py")
sc=importlib.util.module_from_spec(spec); spec.loader.exec_module(sc)
r,x,require,LIMIT=sb.r,sb.x,sb.require,sb.LIMIT
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTORS=HERE/"vectors.tsv"
COPY=ROOT/"src/exchange/tests/data/spot_trigger_modify_115.tsv"
CHANGES=[
    (0x555d81a,"3c02","3c00","resting","arm Y: take the trigger kind 0 for a limit order"),
    (0x555d81c,"0f855a050000","0f1f44000090","resting","arm Y: go on to the lookup with a trigger order"),
    (0x555dd7c,"66c78424d00300000401","66c78424d00300003c00","missing","arm Y: answer 0x3c"),
]


class Trigger:
    trigger=None
    def row(self,side,px,lots,tif,client):
        b=bytearray(super().row(side,px,lots,tif,client))
        if self.trigger:
            price,market,kind=self.trigger
            b[0:8]=(price*100).to_bytes(8,"little"); b[8]=market; b[9]=kind
        return bytes(b)
    def modify(self,*a):
        self.result=super().modify(*a); return self.result
    def transact(self,op):
        f=op.split()
        if f[0]!="modify": return super().transact(op)
        self.trigger=tuple(map(int,f[6][1:].split("/"))) if f[6][0]=="t" else None
        if self.trigger: f[6]="0"
        out=super().transact(" ".join(f)); R=self.result
        if self.u(R,2)==0x104: out[0]+=" "+self.b(self.q(R+8),self.q(R+16)).decode()
        return out


class World(Trigger,sb.SpotBuilderWorld): pass
class CopyWorld(Trigger,sb.SpotBuilderCopy): pass


def scenarios():
    p,m,C1=sc.p,sc.m,sc.C1
    T,S,L="t51000/1/0","t49000/1/1","t50500/0/0"
    bid=p("A",0,49000,40000); ask=p("B",1,51000,40000,2,C1)
    yield "missing",[m("A",999,0,50000,30000,T),m("A",999,0,50000,30000,T,"-",1),p("B",1,50000,30000)]
    yield "resting",[bid,m("A",102,0,49500,30000,S),m("A",102,0,49500,30000,S,"-",1),m("A",102,0,49500,30000)]
    yield "resting_ask",[ask,m("B","c:"+C1,1,50600,30000,L,C1,1),m("B","c:"+C1,1,50600,30000,"t49000/0/1"),p("A",0,51000,40000)]
    yield "other_owner_or_side",[bid,m("B",102,0,49500,30000,S,"-",1),m("A",102,1,49500,30000,S,"-",1)]
    # Errors of the conversion come before it.
    yield "conversion",[bid,m("A",102,0,49500,0,S,"-",1),m("A",102,0,49500,30000,"t0/1/1","-",1),m("A",102,0,49500,30000,"t4900001/1/1","-",1),
                        m("A",102,0,99000,30000,S,"-",1),m("A",102,0,49500,10,S,"-",1)]
    yield "builder",[sc.b("C",30),bid,sc.b(None),m("A",102,0,49500,30000,S,"-",1),p("B",1,49000,40000)]


def run(image,case,patches=None,kind=World):
    name,ops=case
    return sb.run(image,(name,"AB",{},sc.ORD,sc.TRADE+ops),patches,kind)


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true"); a=ap.parse_args()
    image=x.load_image(); require(hashlib.sha256(image.blob).hexdigest()==TARGET,"node #115")
    raw=lambda at,n:bytes(image.blob[image.offset(at):image.offset(at)+n])
    cases=dict(scenarios()); base={}; steps=0; out=[]
    for name,ops in cases.items():
        w,lines=run(image,(name,ops)); c,copy=run(image,(name,ops),kind=CopyWorld)
        require(copy==lines,"the copy prints the same lines: "+name)
        require(sb.SpotBuilderWorld.MODIFY in w.cache and sb.SpotBuilderCopy.MODIFY in c.cache,"entries")
        base[name]=lines; out+=lines; steps+=w.steps
    changes=[]
    for at,old,new,name,what in CHANGES:
        old,new=bytes.fromhex(old),bytes.fromhex(new); require(raw(at,len(old))==old and len(old)==len(new),f"bytes at {at:#x}")
        try: got="differs" if run(image,(name,cases[name]),{at+i:v for i,v in enumerate(new)})[1]!=base[name] else None
        except Exception as e: got="stops"
        changes.append(dict(at=hex(at),old=old.hex(),new=new.hex(),scenario=name,what=what,result=got)); print(hex(at),got)
    require(all(c["result"] for c in changes),"undetected change")
    text="\n".join(out)+"\n"; replies=[l for l in out if l.startswith("reply modify")]
    records=dict(sha256=TARGET,scenarios=len(cases),operations=sum(l.startswith("> ") for l in out),
                 modify_replies={k:replies.count(k) for k in sorted(set(replies))},instructions=steps,changes=changes,
                 vectors=hashlib.sha256(text.encode()).hexdigest())
    print({k:v for k,v in records.items() if k!="changes"})
    body=json.dumps(records,indent=1,sort_keys=True)+"\n"
    if a.save:
        for f in (VECTORS,COPY): f.write_text(text)
        (HERE/"records.json").write_text(body)
    else:
        for f in (VECTORS,COPY): require(f.read_text()==text,f"vector drift {f}")
        require((HERE/"records.json").read_text()==body,"record drift")
    print("ok",records["vectors"])


if __name__=="__main__":
    main()
