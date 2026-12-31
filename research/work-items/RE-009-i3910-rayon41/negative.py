"""Controls on hidden inputs, explicit alternatives, whole extents and metadata."""
from copy import deepcopy
from itertools import product
import struct
import json
import sys

from compare import ADD,load,store,load_target,read,compare,relocations
from exceptions import actions
from forecast import SCOPE,ADDR,BRIDGE,View,placements,runtime,sibling
from outside import DIGEST,word,sha
from compiler import P,require,verify
from controls import reject,flips,equal


def challenge(nodes,forecast):
    v=View(0xa5,nodes)
    rt=runtime(v)
    equal(json.loads(json.dumps(sibling(v,nodes,rt)[1], sort_keys=True)),forecast["bank"])
    tests=[]
    def damage(pc,off,fn,label):
        q=pc+off-v.base[".text"]
        v.parts[".text"][q]^=1
        try:
            reject(fn,label)
            tests.append(dict(role=label,field=pc+off))
        finally:
            v.parts[".text"][q]^=1
    cols=[("join",215),("join",1182),("join",1022),("join",1004),("right",324),
          ("cold_job",68),("cold_job",366),("cross_job",62),("cross_job",657)]
    for key,o in cols:
        field,=[r for r in forecast["plans"][key]["fields"] if r["offset"]==o]
        pc,off=field["witnesses"][0]
        damage(pc,off,lambda:sibling(v,nodes,rt),f"{key}+{o} exterior witness")
    damage(BRIDGE,796,lambda:placements(v,nodes),"wrong launch join")
    for name,link in forecast["links"].items():
        damage(link["root"],link["field"],lambda:placements(v,nodes),name+" callback")
    for key,off in (("cold_job",227),("cross_job",221),("join",440),("join",826),
                    ("join",1230),("join",1254),("right",133),("join",268)):
        copy=deepcopy(nodes)
        (f,)=[r for r in copy[key]["fields"] if r[0]==off]
        f[1]=nodes["folder"]["symbol"]
        reject(lambda:verify(copy),"compiler role substitution")
        tests.append(dict(role="broken "+key,field=off))
    return tests


def aliases(t,nodes,forecast):
    copies=load("anchors.json")["roots"]["alternatives"]
    key="join"
    pc=ADDR[key]
    original=bytes.fromhex(forecast["plans"][key]["bytecode"])
    native=t.body(pc,len(original))
    out=[]
    for stack,result in product(copies["stack"]["candidates"],copies["result"]["candidates"]):
        b=bytearray(original)
        for addr,off in ((stack,1230),(result,1254)):
            struct.pack_into("<i",b,off,addr-pc-off-4)
        diffs=compare(b,native,[])["raw_difference_offsets"]
        require((not diffs)==(stack==ADDR["stack"] and result==ADDR["result"]),"cleanup assignment")
        out.append(dict(stack=stack,result=result,differences=diffs))
    require(len(out)==15,"cleanup product")
    return out


def main():
    forecast=load("forecast.json")
    nodes=load("objects.json")
    pre=challenge(nodes,forecast)
    t=load_target()
    copies=aliases(t,nodes,forecast)
    options=load("comparison.json")
    out={}
    for r in options["records"]:
        key=r["role"]
        plan=forecast["plans"][key]
        p=plan["pc"]
        linked=bytes.fromhex(plan["bytecode"])
        n=len(linked)
        native=t.body(p,n)
        flips_code=flips(linked,native,8)
        for delta in (-1,1):
            reject(lambda: equal(t.body(p+delta,n),linked),"slid text")
        reject(lambda:compare(native,linked[:-1],[]),"truncation")
        masked=relocations(nodes[key])
        source=bytes.fromhex(nodes[key]["body"])
        field_tests=[]
        for i,f in enumerate(plan["fields"]):
            o=f["offset"]
            wrong=bytearray(linked)
            struct.pack_into("<i",wrong,o,f["value"]+8)
            reject(lambda:equal(wrong,native),"wrong referent")
            require(not compare(source,native,masked[:i]+masked[i+1:])["relocation_qualified"],"missing field")
            if f["kind"]==22:
                wrong=bytearray(source)
                wrong[o-1]^=8
                reject(lambda:compare(wrong,native,masked),"wrong TLS register")
            field_tests.append(o)
        m=plan["frame"]
        records=r["metadata"]
        metatests=0
        for i,chunk in (("index",m["header"]),("lsda",m["exception"]),
                        ("fde",m["candidates"][hex(records["lsda"]["address"])])):
            desc=records[i]
            ptr=desc["address"]
            b=bytes.fromhex(chunk)
            section=desc["section"]
            metatests+=flips(read(t,section,ptr,len(b)),b,8)
            for delta in (-1,1):
                reject(lambda:equal(read(t,section,ptr+delta,len(b)),b),"slid metadata")
        lsda=bytearray.fromhex(m["exception"])
        if lsda[1]==0x9b:
            lsda[-8]^=1
            reject(lambda:actions(lsda,source),"bad catch-all typeinfo")
        else:
            lsda[3]^=1
            reject(lambda:actions(lsda,source),"bad exception extent")
        out[key]=dict(code_bit_substitutions=flips_code,metadata_bit_substitutions=metatests,
                      omitted_and_shifted_fields=field_tests,other_lsda_addresses=len(m["lsda_options"])-1)
    print("rejected",len(pre),"input changes and",len(copies)-1,"alternative cleanup pairs")
    for k in ("code_bit_substitutions","metadata_bit_substitutions","other_lsda_addresses"):
        print(k,sum(x[k] for x in out.values()))
    store("controls.json",dict(witnesses=pre,cleanup_pairs=copies,after_reveal=out))


if __name__=="__main__":
    main()
