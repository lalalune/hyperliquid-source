"""Leave the three roots out, then leave their right callback out.

These are additional identity checks on the original simultaneous forecast.
None of their observations feeds its fields. See README for the surviving
local-copy assumption.
"""
import json
import sys
from compiler import P,require
from forecast import SCOPE,ADDR,BRIDGE,match,refs,operand,runtime,verify
import outside
from outside import TARGET,DIGEST,View,sha,one


def view(nodes,selected,fill):
    subs={p:k for p,k in SCOPE.items() if k in selected}
    outside.SUBJECTS=subs
    outside.STARTS=tuple(subs)
    return View(fill,nodes)


def roots(nodes,fill):
    v=view(nodes,("join","cold_job","cross_job"),fill)
    anchor=operand(v,0x2b7f5b0,0x1230)
    require(anchor==BRIDGE,"wrong launcher edge")
    b=refs(v,anchor,nodes["bridge"])
    roots={"join":b[796]}
    for f,off,at in (("cold",1069,87),("cross",1239,116)):
        require(b[off] in match(v,nodes[f]),"wrong injection root")
        roots[f+"_job"]=operand(v,b[off],at)
    require(roots=={k:ADDR[k] for k in roots},"wrong root anchors")
    callback,=match(v,nodes["right"])
    require(operand(v,callback,133)==BRIDGE,"right callback of wrong bridge")
    rt=runtime(v)
    copies={k:match(v,nodes[k]) for k in ("stack","result")}
    require([len(copies[k]) for k in ("stack","result")]==[5,3],"cleanup copy sets")
    incoming=v.incoming([p for pcs in copies.values() for p in pcs])
    plain={}
    for k,pcs in copies.items():
        visible=set(pcs)&set(v.dyn.values())
        require(not visible,"dynamically published cleanup")
        for p in pcs:
            require(list(refs(v,p,nodes[k]).values())==[rt["free"],rt["free"],rt["resume"]],
                    "cleanup allocator")
        choice=one(p for p in pcs if not incoming[p])
        require(all(len(incoming[p])==1 for p in pcs if p!=choice),"ambiguous incoming users")
        # Crosscheck the classifier on every matched exterior copy. Given
        # the launch consumer, hide one other sole caller, one at a time.
        controls=[]
        for p in pcs:
            if p==choice:
                continue
            src,=incoming[p]
            survivors=[a for a in pcs if a!=choice and not set(incoming[a])-{src}]
            require(survivors==[p],"copy omission control")
            controls.append(dict(hide=src,remaining=p))
        plain[k]=dict(role=k,candidates=pcs,links={hex(p):incoming[p] for p in pcs},
                      unique_no_caller=choice,prior_visible_omissions=controls)
    require(callback==ADDR["right"] and all(plain[k]["unique_no_caller"]==ADDR[k] for k in plain),
            "conditional assignment changed")
    return dict(roots=roots,callback=callback,alternatives=plain)


def queued(nodes,fill):
    v=view(nodes,("right",),fill)
    a=operand(v,0x2b7f5b0,0x1230)
    p=operand(v,a,796)
    require(a==BRIDGE and match(v,nodes["join"])==[p],"wrong join")
    require(operand(v,p,440)==operand(v,p,826)==BRIDGE,"wrong recursive calls")
    lea=one(i for i in v.code(p) if i.address+i.size==p+272)
    require(lea.mnemonic=="lea" and "rip" in lea.op_str,"job publication")
    job=operand(v,p,268)
    require(job==ADDR["right"] and v.incoming([job])[job]==[(p,lea.address)],"right job anchor")
    return dict(bridge=a,join=p,lea=lea.address,job=job,bytes=bytes(lea.bytes).hex())


def run():
    require(sha(TARGET.read_bytes())==DIGEST,"node #115")
    nodes=json.loads((P/"objects.json").read_bytes())
    verify(nodes)
    result={}
    for method in (roots,queued):
        first=method(nodes,0)
        require(method(nodes,0xcc)==first,"changed anchor")
        result[method.__name__]=first
    outside.SUBJECTS=SCOPE
    outside.STARTS=tuple(SCOPE)
    data=json.dumps(result,indent=2)+"\n"
    if sys.argv[1:]==["--record"]:
        (P/"anchors.json").write_text(data)
    require((P/"anchors.json").read_text()==data,"anchors")
    print("external roots",*[hex(x) for x in result["roots"]["roots"].values()])
    for name,r in result["roots"]["alternatives"].items():
        print(name,"copies",len(r["candidates"]),"unattributed after root omission",hex(r["unique_no_caller"]))
    print("right job LEA",hex(result["queued"]["lea"]),hex(result["queued"]["job"]))


if __name__=="__main__":
    run()
