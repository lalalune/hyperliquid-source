"""RE-006 (#3915). Which bytes of node #115's 0x2b8-byte book event records
does the target actually write?

Reruns the whole-call replays of RE-006-node115-whole-match-call (85
sequences) and RE-006-i3915-modify-whole-call (38 sequences) three times:
as committed, and with the dead stack below rsp-8 filled with 0x5a, then
0xc3, at every call instruction. A byte that is the fill value in every
record of a tag under both fills is never written by the code that builds
the record; the record is still copied whole (memcpy of 0x2b8 bytes), so
such bytes carry whatever the stack held. Nothing is executed natively.

  python3 -B research/work-items/RE-006-i3915-event-record-unwritten/verify.py          # check
  python3 -B research/work-items/RE-006-i3915-event-record-unwritten/verify.py --save   # rewrite records
"""
import argparse,hashlib,importlib.util,json,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
WI=HERE.parent
sys.path.insert(0,str(WI/"RE-006-i3915-modify-whole-call"))
import replay_modify as rm
import modify_scenarios as msc
r,x,require=rm.r,rm.x,rm.require


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path); m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m); return m


wv=load("whole_verify",WI/"RE-006-node115-whole-match-call/verify.py")
mv=load("modify_verify",WI/"RE-006-i3915-modify-whole-call/verify.py")
import scenarios as wsc

TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FILLS=(None,0x5a,0xc3)
STRIDE=0x2b8
OLD_TAIL=bytes(0x1a)+b"\1"+bytes(9)          # the check RE-006-node115-whole-match-call made before


def world(base,fill,store):
    class W(base):
        def step(self,row):
            if fill is not None and row.op=="call":
                m=self.memory; top=self.regs[x.RSP]-8-m.stack_base
                m.stack[:top]=bytes([fill])*top
            return super().step(row)
        def events(self,EV,*a,**k):
            ptr,n=self.q(EV+8),self.q(EV+16)
            for i in range(n): store.append((getattr(self,"case",""),self.b(ptr+STRIDE*i,STRIDE)))
            return super().events(EV,*a,**k)
    return W


def run_all(image,fill):
    store=[]; modify=[]; whole=[]
    W=world(rm.ModifyWorld,fill,store)
    for name,users,ops in msc.all_scenarios():
        w=W(image); w.case=name; w.build([r.USERS[c] for c in users],cash=mv.CASH)
        modify.append(mv.header(name,users))
        for op in ops: modify+=["> "+op]+w.transact(op)
    W2=world(r.World,fill,store)
    for case in wsc.all_scenarios():
        _,lines,_=wv.run(image,case,kind=W2); whole+=lines
    return "\n".join(modify)+"\n","\n".join(whole)+"\n",store


def runs(offsets):
    out=[]
    for o in offsets:
        if out and out[-1][1]==o: out[-1][1]=o+1
        else: out.append([o,o+1])
    return [f"{a:#x}..{b:#x}" for a,b in out]


def trace_0x1f4(image):
    """Provenance of payload +0x2a0 in the one record where it is 0x1f4."""
    name,users,ops=next(c for c in msc.all_scenarios() if c[0]=="fill_event_tail")
    class T(rm.ModifyWorld):
        def step(self,row):
            self.last=row; return super().step(row)
    w=T(image); w.build([r.USERS[c] for c in users],cash=mv.CASH)
    m=w.memory; prov={}; wr,pb,cp=m.write,m.put_bytes,m.copy
    def write(a,n,v):
        for i in range(n): prov[a+i]=("write",w.last.va if w.last else 0,a,n)
        return wr(a,n,v)
    def put_bytes(a,d):
        for i in range(len(d)): prov[a+i]=("put",w.last.va if w.last else 0,a,len(d))
        return pb(a,d)
    def copy(d,s,n):
        src=[prov.get(s+i) for i in range(n)]; cp(d,s,n)
        for i in range(n): prov[d+i]=("copy",w.last.va,d,s,n,w.regs[x.RSP],src[i])
    w.last=None; m.write=write; m.put_bytes=put_bytes; m.copy=copy
    for op in ops[:-1]: w.transact(op)
    seen={}
    base_events=T.events
    def ev(self,EV,*a,**k):
        seen["EV"]=EV; return base_events(self,EV,*a,**k)
    T.events=ev
    try: w.transact(ops[-1])
    finally: T.events=base_events
    EV=seen["EV"]; ptr,n=w.q(EV+8),w.q(EV+16)
    rec=[ptr+STRIDE*i for i in range(n) if w.q(ptr+STRIDE*i)==6]
    require(len(rec)==1 and w.u(rec[0]+8+0x2a0,4)==0x1f4,"the 0x1f4 record")
    chain=[]; p=prov.get(rec[0]+8+0x2a0)
    while p:
        if p[0]=="copy":
            chain.append(dict(kind="memcpy",at=hex(p[1]),dst=hex(p[2]),src=hex(p[3]),n=hex(p[4]),rsp=hex(p[5]))); p=p[6]
        else:
            chain.append(dict(kind=p[0],at=hex(p[1]),addr=hex(p[2]),n=p[3])); p=None
    return dict(scenario=name,operation=ops[-1],record_index=(rec[0]-ptr)//STRIDE,chain=chain)


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true"); a=ap.parse_args()
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==TARGET,"node #115")
    t=time.time(); res={}; log=[]
    want_m,want_w=mv.VECTORS.read_text(encoding="utf-8"),wv.VECTORS.read_text(encoding="utf-8")
    for fill in FILLS:
        mtext,wtext,store=res[fill]=run_all(image,fill)
        same=mtext==want_m and wtext==want_w
        log.append(f"fill {fill if fill is None else hex(fill)}: modify lines {mtext.count(chr(10))} whole lines {wtext.count(chr(10))} "
                   f"records {len(store)} equal to committed vectors {same}")
        require(same,"printed lines do not depend on the dead stack")
    stores={f:res[f][2] for f in FILLS}
    require(len({len(s) for s in stores.values()})==1,"same records")
    tags=sorted({rec[0] for _,rec in stores[None]})
    table={}
    for tag in tags:
        idx=[i for i,(_,rec) in enumerate(stores[None]) if rec[0]==tag]
        def unwritten(i,o): return stores[0x5a][i][1][o]==0x5a and stores[0xc3][i][1][o]==0xc3
        never=[o-8 for o in range(8,STRIDE) if all(unwritten(i,o) for i in idx)]
        some=[o-8 for o in range(8,STRIDE) if any(unwritten(i,o) for i in idx) and o-8 not in never]
        table[tag]=dict(records=len(idx),unwritten_in_every_record=runs(never),unwritten_in_some=runs(some))
        log.append(f"tag {tag} records {len(idx)} payload unwritten in every record {' '.join(runs(never)) or '-'}; in some {' '.join(runs(some)) or '-'}")
    # Tag 6 tail: what the old and the corrected check see.
    six=[i for i,(_,rec) in enumerate(stores[None]) if rec[0]==6]
    tail_written=sum(1 for i in six if not any(stores[0x5a][i][1][8+o]==0x5a and stores[0xc3][i][1][8+o]==0xc3 for o in range(0x29b,0x2a4)))
    old={f:sum(1 for i in six if stores[f][i][1][8+0x280:8+0x2a4]!=OLD_TAIL) for f in FILLS}
    new={f:sum(1 for i in six if stores[f][i][1][8+0x280:8+0x29b]!=OLD_TAIL[:0x1b] or
                int.from_bytes(stores[f][i][1][8+0x278:8+0x280],"little")!=1) for f in FILLS}
    log.append(f"tag 6: +0x29b..+0x2a4 written in {tail_written} of {len(six)} records")
    log+=[f"tag 6 old tail check (+0x280..+0x2a4) fails: fill {f if f is None else hex(f)} {old[f]} of {len(six)}" for f in FILLS]
    log+=[f"tag 6 corrected check (+0x278 = 1, +0x280..+0x29b) fails: fill {f if f is None else hex(f)} {new[f]} of {len(six)}" for f in FILLS]
    require(all(v==0 for v in new.values()) and old[None]==1 and old[0x5a]>0 and old[0xc3]>0,"tail checks")
    one=[i for i in six if stores[None][i][1][8+0x2a0:8+0x2a4]==(0x1f4).to_bytes(4,"little")]
    require(len(one)==1 and stores[0x5a][one[0]][1][8+0x2a0:8+0x2a4]==b"\x5a"*4
            and stores[0xc3][one[0]][1][8+0x2a0:8+0x2a4]==b"\xc3"*4,"0x1f4 is dead-stack content")
    log.append(f"0x1f4 record ({stores[None][one[0]][0]}): +0x2a0 = 5a5a5a5a / c3c3c3c3 under the fills")
    trace=trace_0x1f4(image)
    require([c["at"] for c in trace["chain"]]==["0x59636cb","0x5b029f8","0x5904a7d"],"0x1f4 provenance")
    log+=["provenance "+" <- ".join(f"{c['kind']} at {c['at']}" for c in trace["chain"])]
    log+=[f"vectors {hashlib.sha256(want_m.encode()).hexdigest()} {hashlib.sha256(want_w.encode()).hexdigest()}",
          f"seconds {time.time()-t:.0f}"]
    text="\n".join(log)+"\n"; print(text,end="")
    records=dict(target=TARGET,stride=hex(STRIDE),fills=[hex(f) for f in FILLS if f is not None],
                 vectors={str(mv.VECTORS.relative_to(r.ROOT)):hashlib.sha256(want_m.encode()).hexdigest(),
                          str(wv.VECTORS.relative_to(r.ROOT)):hashlib.sha256(want_w.encode()).hexdigest()},
                 payload_offsets=table,tag6_tail=dict(records=len(six),written_29b_2a4=tail_written,
                                                       old_check_failures={str(k):v for k,v in old.items()},
                                                       corrected_check_failures={str(k):v for k,v in new.items()}),
                 value_0x1f4=trace)
    body=json.dumps(records,indent=1,sort_keys=True)+"\n"
    if a.save:
        (HERE/"records.json").write_text(body, encoding="utf-8"); (HERE/"replay.log").write_text(text, encoding="utf-8")
    else:
        require((HERE/"records.json").read_text(encoding="utf-8")==body,"record drift")
        require((HERE/"replay.log").read_text(encoding="utf-8").split("seconds")[0]==text.split("seconds")[0],"log drift")
    print("ok")


if __name__=="__main__": main()
