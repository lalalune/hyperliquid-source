"""Additional conditions and projections on the verified lower checkpoint table."""
from collections import Counter
import json
import sys
from capture import BRIDGE, ENTRY, WORK, LAUNCH, P, MEM, IMM, Image, old, eq, require, ref, prior
from split import startup, split_ops, serial, registry_ready
from schedule import intervals, summary
from pairs import nested, shape, direct, collection


def tsv(rows):
    cols=list(rows[0])
    return "\n".join(["\t".join(cols)]+["\t".join(str(r[k]) for k in cols) for r in rows])+"\n"


def names(g):
    # Labels remain inferred. Recheck the compact source argument and exact key
    # bytes of every exchange entry, including the non-adjacent final key.
    def at(entry):
        pc,h=entry
        b=bytes.fromhex(h)
        address=int(pc,16)
        eq(g.read(".text",address,len(b)),b,"compact instruction")
        (i,)=g.cs.disasm(b,address)
        eq(i.size,len(b),"compact boundary")
        return i
    labels=["Locus"]
    for r in prior("RE-009-node115-checkpoint-to-root-slots"):
        if r["scope"]!="exchange":
            continue
        slot=len(labels)
        eq(slot,r["index"],"compact ordinal")
        code=r["compact"]
        key=r["key"].encode()
        loc=ref(at(code["key_address"]))
        eq(g.read(".rodata",loc,len(key)),key,"compact key")
        size=at(code["key_length"]).operands[1]
        eq((size.type,size.imm),(IMM,len(key)),"key length")
        src=[at(i) for i in code["source_args"]]
        d,=g.rows[slot]["state_offsets"]
        if slot==58:
            eq((src[0].mnemonic,src[0].op_str),("add",f"r15, {d:#x}"),"last source")
        else:
            require(any(x.type==MEM and x.mem.disp==d for i in src for x in i.operands),"source offset")
        labels.append(r["key"])
    eq(len(labels),59,"label count")
    return labels


def controls(g):
    lines=[]
    def reject(label,fn):
        try:
            fn()
        except ValueError as e:
            lines.append(f"rejected {label} ({e})")
        else:
            raise ValueError("accepted "+label)

    def mutate(label,a,off,byte,mask,fn):
        original=g.index(a)[off]
        b=bytearray(original.bytes)
        b[byte]^=mask
        (i,)=g.cs.disasm(b,a+off)
        eq(i.size,original.size,"negative instruction boundary")
        try:
            g.index(a)[off]=i
            reject(label,fn)
        finally:
            g.index(a)[off]=original

    reject("zero worker count",lambda: intervals(0,True))
    reject("unknown budget choice",lambda: intervals(2,True,"both-inline"))
    mutate("accept 58 children",LAUNCH,0x66a,-1,1,lambda: startup(g))
    mutate("start already stopped",LAUNCH,0x119d,-1,1,lambda: startup(g))
    mutate("leaf instead of absent",ENTRY,0x489,2,1,lambda: startup(g))
    mutate("receiver methods exchanged",WORK,0x9a,-1,0x38,lambda: serial(g))
    mutate("constructor dispatched as visit",WORK,0xc0,-1,0x38,lambda: serial(g))
    mutate("right-priority reduce",BRIDGE,0x328,1,1,lambda: split_ops(g))
    mutate("different TLS offset",BRIDGE,0x17e,3,8,lambda: split_ops(g))
    mutate("inverted option",0x22a1740,0x16,0,1,lambda: direct(g,0x22a1740,"optional",2))
    mutate("one word in empty container",0x14ceaa0,3,3,1,
           lambda: shape.__wrapped__(g,0x14ceaa0))
    a,b=g.rows[17],g.rows[24]
    require(a["table"]!=b["table"] and g.table(a["table"])==g.table(b["table"]),"equal-method control")
    k=a["table"]+32
    oldval=g.slots[k]
    try:
        g.slots[k]=a["visitor"]
        reject("same constructor and visitor",lambda: g.table(a["table"]))
    finally:
        g.slots[k]=oldval
    # The method pair by itself cannot detect this substitution. The source
    # of the metadata word must also agree with the original launcher.
    g.base["rayon"]["launcher"]["rows"][17]["table"]=b["table"]
    try:
        reject("equal methods, wrong table",g.launcher)
    finally:
        g.base["rayon"]["launcher"]["rows"][17]["table"]=a["table"]
    return lines


def run():
    g=Image()
    startup(g)
    split_ops(g)
    registry_ready(g)
    serial(g)
    labels=names(g)
    profiles,log,pairs=summary(g)
    tables,children=[],[]
    for r in g.rows:
        j=r["slot"]
        role,a,n,sub=nested(g,r)
        row=dict(slot=j,key=labels[j],state_offset=",".join(map(hex,r["state_offsets"])),
                 descriptor=hex(r["table"]),visit=hex(r["visitor"]),terminal=hex(a),
                 constructor=hex(r["constructor"]),role=role,shape=n)
        for flag in ("local","injected"):
            for w in (1,2,4,8,16,32):
                row[flag+str(w)]=",".join(map(str,sorted(pairs[(flag,w,j)])))
        tables.append(row)
        children.extend(sub)
    g.check_prior()
    counts=Counter(x["items"] for x in children)
    classes=Counter(x["role"] for x in tables)
    leaves=sum(r["shape"]=="leaf" for r in tables)
    eq((leaves,len(tables)-leaves,len(children)),(12,47,203),"nested extent")
    eq(counts,Counter(one=181,u64_at_16=4,u64_at_24=11,**{"u32==1":3,"u32!=2":3,"u8==1":1}),
       "input cardinalities")
    eq([x["slot"] for x in tables if x["local32"]=="5"],[0,7,14,29,44],"depth five")
    nested_visits={x["visit"] for x in children}
    constructors={x["create"] for x in children}
    eq((len(nested_visits),len(constructors-{"inline"})),(115,70),"second level")
    eq([(x["slot"],x["child"]) for x in children if x["shape"]==0],[(32,1)],"empty node")
    info=[f"node #115 {old.SHA}",
          f"slots {len(tables)} terminals {leaves} branches {59-leaves} positions {len(children)}",
          "outer "+json.dumps(classes,sort_keys=True),"inner "+json.dumps(counts,sort_keys=True),
          f"nested distinct visits {len(nested_visits)} constructors {len(constructors)-1} plus inline",
          f"FDEs {len(g.seen)} selected instructions {len(g.words)}",
          "depth entries dN:slots/distinct_visits/distinct_creates"]+log
    files={
        "slots.tsv":tsv(tables),"nested.tsv":tsv(children),
        "schedules.json":json.dumps(profiles,separators=(",",":"), sort_keys=True)+"\n",
        "instructions.tsv":"fde\taddress\thex\tinstruction\n"+"\n".join(g.witness())+"\n",
        "ranges.tsv":tsv([dict(start=hex(a),end=hex(g.ends[a]),sha256=old.sha(g.body(a)))
                          for a in sorted(g.seen)]),
        "bounds.log":"\n".join(info)+"\n"}
    checks=controls(g)
    files["receiver-controls.log"]="\n".join(checks)+"\n"
    for name,data in files.items():
        if sys.argv[1:]==["--record"]:
            (P/name).write_text(data)
        eq((P/name).read_text(),data,name)
    print("\n".join(info[:6]))
    print("receiver controls",len(checks))


if __name__=="__main__":
    run()
