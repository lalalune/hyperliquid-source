"""Predict complete Rayon sections using independent exterior data."""
import json
import struct
import sys

from outside import DIGEST, TARGET, SUBJECTS, STARTS, WORK, View, at_target, call_sites
from outside import check, instructions, one, sha, word

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



PC = {key: pc for pc, key in SUBJECTS.items()}
RUNTIME = {
    "free": ("RE-002-node115-jemalloc-source-link", 84307, 165),
    "malloc": ("RE-002-node115-jemalloc-source-link", 50066, 194),
    "cleanup": ("RE-002-node115-sysroot-call-link", 3181, 20),
    "personality": ("RE-002-node115-std-vtable-link", 4788, 1439),
}


def operand(v, pc, off):
    return at_target(v.at(pc+off, 4), pc+off, 0)


def refs(v, pc, obj):
    return {o: (word(v.at(pc+o,4)) if k in (22,23) else operand(v,pc,o)) for o,_,k,_ in obj["fields"]}


def direct(v, pc):
    return [operand(v, pc, i.address+i.size-4-pc) for i in v.code(pc)
            if i.size == 5 and i.bytes[0] in (232, 233) and i.mnemonic in ("jmp", "call")]


def unique_got(v, pc):
    return one(a for a, dest in v.dyn.items() if dest == pc and a in v.got)


def runtime(v):
    out = {}
    text = v.parts[".text"]
    for key, (folder, off, n) in RUNTIME.items():
        data = (WORK/folder/"linked-code.bin").read_bytes()[off:off+n]
        start = text.index(data)
        pc = start+v.base[".text"]
        check(len(data) == n and text.find(data, start+1) < 0 and v.sizes[pc] == n, "runtime shape")
        slot = one(a for a,d in v.dyn.items() if d == pc)
        check((key == "personality") == (slot not in v.got), "runtime cell")
        out[key] = slot
    out["resume"] = one(v.plt)
    return out


def relaxed(obj):
    # x86-64 psABI initial-exec to local-exec, retaining the destination register.
    body = bytearray.fromhex(obj["body"])
    for o, n, k, a in obj["fields"]:
        check(body[o:o+4] == bytes(4), "nonzero RELA field")
        if k==22:
            rex, opcode, modrm = body[o-3:o]
            check(rex in (0x48,0x4c) and opcode==0x8b and modrm&0xc7==5 and a==-4, "GOTTPOFF mov")
            body[o-3:o] = bytes((0x48 if rex==0x48 else 0x49,0xc7,0xc0|((modrm>>3)&7)))
    return body


def match(v, obj):
    return v.matches(relaxed(obj), [o for o,*_ in obj["fields"]])


def frame(v,rt,pc,obj):
    layout = v.layout[pc]
    sites = call_sites(bytes.fromhex(obj["lsda"]), instructions(bytes.fromhex(obj["body"]), 0))
    f, cie = layout["frame"], layout["cie"]
    cf = bytearray.fromhex(obj["cie"])
    if obj["lsda"]:
        check(cf[19:23] == bytes(4), "personality")
        struct.pack_into("<i", cf, 19, rt["personality"]-cie-19)
    check(v.at(cie,len(cf),".eh_frame") == cf, "external CIE")
    ff = bytearray.fromhex(obj["fde"])
    check(ff[8:12] == bytes(4) and word(ff,12) == len(obj["body"])//2, "function extent")
    length = layout["frame_size"]
    check(len(ff)-4 <= length <= len(ff)+4 and not any(ff[length:]), "nontrivial CFI padding")
    ff = (ff+bytes(4))[:length]
    struct.pack_into("<IIi", ff,0,length-4,f+4-cie,pc-f-8)
    frames = {}
    if obj["lsda"]:
        check(ff[16:21] == b"\x04"+bytes(4), "LSDA pointer")
        for option in layout["lsda_options"]:
            trial = ff.copy()
            struct.pack_into("<i",trial,17,option-f-17)
            frames[hex(option)] = trial.hex()
        if len(frames)==1:
            ff = bytes.fromhex(one(frames.values()))
    base = v.base[".eh_frame_hdr"]
    return dict(**layout, search_hex=struct.pack("<ii",pc-base,f-base).hex(), fde_hex=ff.hex(), fde_candidates=frames,
                lsda_hex=obj["lsda"], cie_hex=cf.hex(), call_sites=sites)



def link(pc,obj,addresses):
    b = relaxed(obj)
    fields = []
    for (o,n,k,a),dest in zip(obj["fields"], addresses, strict=True):
        check(k in (2,4,9,22) and a==-4 and dest is not None,"unexpected field")
        f = dict(offset=o,kind=k,addend=a,name=n,to=dest)
        if k==22:
            check("WORKER_THREAD_STATE" in n and dest < 0 and dest % 8==0,"unexpected TLS")
            f.update(relaxation="gottpoff-ie-le", opcode=b[o-3:o].hex())
            value = dest
        else:
            value = dest+a-pc-o
        struct.pack_into("<i",b,o,value)
        fields.append(dict(**f,word=word(b,o)))
    return bytes(b),fields


def peers(v,obj,cand,rt):
    roles = {}
    witnesses = {}
    for key,tail in (("due",802),("fills",896)):
        pc = one(cand[key])
        d = refs(v,pc,obj[key])
        evidence = dict(worker=d[279],free=d[355],registry=d[366],tls=d[550],literal=d[tail],
                        location=d[tail+7],panic=d[tail+18],resume=d[tail+91],cleanup=d[tail+97])
        check(d[565]==d[366] and d[355]==rt["free"],"mismatched registry or allocator")
        for name,addr in evidence.items():
            check(roles.setdefault(name,addr)==addr,"inconsistent "+name)
        witnesses[key]=dict(pc=pc,operands=d)
    for name in ("free","cleanup","resume"):
        check(roles[name]==rt[name],"runtime substitution")
    worker = roles["worker"]
    code = v.code(worker)
    check([(i.mnemonic,i.op_str) for i in code]==[("mov","rax, qword ptr fs:[0]"),
          ("lea",f"rax, [rax - {abs(roles['tls']):#x}]"),("ret","")],"thread-pointer accessor")
    check(roles["tls"]<0 and roles["tls"]%8==0 and v.at(roles["literal"],9,".rodata")==b"mid > len",
          "worker TLS or literal")
    loc = roles["location"]
    data = v.at(loc,24,".data.rel.ro")
    check(loc in v.dyn and word(data,16)==843 and word(data,20)==40 and
          v.at(v.dyn[loc],word(data,8),".rodata").endswith(b"/rayon/src/slice/mod.rs"),"slice panic location")
    for name in ("registry","panic"):
        cell = roles[name]
        check(cell == unique_got(v,v.dyn[cell]) and v.dyn[cell] in v.sizes,"GOT")
    for k in ("a","b","c","fills","due"):
        fields = obj[k]["fields"]
        check(len([1 for o,n,kind,a in fields if kind==22 and "WORKER_THREAD_STATE" in n])==1,
              "different TLS variable")
    return roles,witnesses


def job_graph(v,obj,cand,key,helper,tls):
    # Match the join closure, both recursive calls, and a third call in
    # its right-hand job. Find cold/cross roots by following their job LEAs.
    join_key = "join_"+key
    j2 = 983 if key in ("a","b") else 969
    join = one(p for p in cand[join_key] if operand(v,p,466)==operand(v,p,j2)==helper)
    right = operand(v,join,274)
    check(right in cand["job_"+key] and operand(v,right,101)==helper,"right job")
    drop_code = operand(v,right,147)
    drop_fields = {"a":[1009,1464,1503],"b":[1009,1464,1503],"c":[1584],"fills":[1603]}[key]
    check(all(operand(v,join,o)==drop_code for o in drop_fields),"list cleanup consensus")
    result = dict(join=join,recursive_fields=[466,j2],job=right,drop=drop_code,drop_fields=drop_fields)
    if key=="fills":
        return result
    for mode,job_at,join_at,tls_at in (("cold",146,149,39),("cross",159,147,37)):
        # The LOCK_LATCH in the cold routine is a different TLS cell.
        jobs = cand[mode+"_job_"+key]
        job = one(pc for pc in jobs if operand(v,pc,join_at)==join)
        root = one(pc for pc in cand[mode+"_"+key] if operand(v,pc,job_at)==job)
        check(word(v.at(job+tls_at,4))==tls,"worker TLS disagreement")
        check(any(i.mnemonic=="lea" and i.address+i.size-4==root+job_at and "rip" in i.op_str
                  for i in v.code(root)),"worker job LEA")
        result[mode] = root
        result[mode+"_job"] = job
    check(word(v.at(result["cold"]+25,4))!=tls,"latch confused with worker")
    return result


def alloc(v,obj,cand,rt,graphs):
    choices = {}
    for k in ("c","fills"):
        pairs = [(p,operand(v,p,133)) for p in cand["push_"+k]]
        choices[k] = one([p,q] for p,q in pairs if q in cand["node_"+k])
    check(len(set(cand["push_c"]))==2 and cand["push_c"]==cand["push_fills"] and
          operand(v,one(cand["fills"]),236)==choices["fills"][0] and
          set(cand["push_c"])=={r[0] for r in choices.values()},"push alternatives")
    for k,operation in (("c",("shl","rsi, 4")),("fills",("imul","rsi, rax, 0x98"))):
        child = choices[k][1]
        for p in (child,graphs[k]["join"]):
            check(operation in [(i.mnemonic,i.op_str) for i in v.code(p)],"stride mismatch")
    complete,drop = one(cand["complete_ab"]),one(cand["drop_ab"])
    check(operand(v,complete,226)==graphs["a"]["drop"]==graphs["b"]["drop"]==drop,"80-byte drop")
    check(graphs["c"]["drop"] in cand["drop_c"] and len(cand["drop_c"])==2,"48-byte drop")
    common = refs(v,complete,obj["complete_ab"])
    check([common[o] for o in (66,176,234,240,246)]==
          [rt[k] for k in ("malloc","free","resume","cleanup","cleanup")],"complete allocator")
    for pc in cand["push_c"]:
        check([operand(v,pc,o) for o in (39,120,141)]==[rt["malloc"],common[203],rt["resume"]],
              "allocation failure")
    check(common[203] in v.got and v.dyn[common[203]] in v.sizes,"allocation failure function")
    check(one(cand["drop_list"])!=drop,"stride mismatch")
    return dict(pairs=choices,complete=complete,alloc_failure=common[203],drop_list=one(cand["drop_list"]))


def users(v,obj,cand,roles,graphs,incoming):
    collectors = {}
    for key in ("a","b","c"):
        graph = graphs[key]
        helper = PC[key]
        rows = incoming[helper]
        root,site = one((pc,ins) for pc,ins in rows if pc not in (graph["join"],graph["job"]))
        shift = int(key=="c")
        check(site-root==0xb1+shift and operand(v,root,0xb2+shift)==helper and
              sorted(rows)==sorted([(root,site),(graph["job"],graph["job"]+100)]+
                  [(graph["join"],graph["join"]+o-1) for o in graph["recursive_fields"]]),
              "bridge callers")
        check(operand(v,root,0x56+shift)==roles["worker"] and operand(v,root,0x6c+shift)==roles["registry"],
              "collector worker lookup")
        check(direct(v,root).count(graph["drop"])==(2 if shift else 3),"collector drop")
        collectors[key]=root
    list_callers = []
    for pc,site in incoming[PC["list"]]:
        check(v.sizes[pc]==790 and operand(v,pc,site-pc+1)==PC["list"] and
              sum(i.mnemonic=="imul" and i.op_str.endswith(", 0x810") for i in v.code(pc))==3 and
              roles["worker"] in direct(v,pc),"2064-byte list caller")
        list_callers.append(pc)
    check(len(set(list_callers))==3,"list multiplicity")
    check(sum(i.mnemonic=="imul" and i.op_str.endswith(", 0x810") for i in
              instructions(bytes.fromhex(obj["list"]["body"]),0))==2,"completion stride")
    return collectors,list_callers


def readers(v,cand,collectors,parents):
    # Every user root has a unique 521-byte caller and two 2099-byte
    # readers. Each reads the Vec at the end of the dex region, just
    # before the registry reference in the corresponding fold.
    folds = {key:one(cand["fold_"+key]) for key in ("a","b","c")}
    evidence = {}
    for key in ("a","b"):
        pc = collectors[key]
        wrapper,site = one(parents[pc])
        check(v.sizes[wrapper]==521 and site==wrapper+0xcd and operand(v,wrapper,0xce)==pc,"user collector")
        table = [p for p in direct(v,wrapper) if v.sizes.get(p)==2099]
        check(len(set(table))==len(table)==2,"two sibling readers")
        reg = one({word(v.at(p+0x3c,4))+8 for p in table})
        for p in table:
            seq = {(i.mnemonic,i.op_str) for i in v.code(p)}
            check(("mov",f"rax, qword ptr [rbp + {reg-16:#x}]") in seq and
                  ("imul",f"rcx, qword ptr [rbp + {reg-8:#x}], 0x510") in seq, "reader layout")
        registered = reg+31*8
        slots = registered+0xa0
        check(any(i.mnemonic=="movups" and i.op_str==f"xmm0, xmmword ptr [rsi + {slots:#x}]"
                  for i in v.code(wrapper)),"state map location")
        def agrees(fold):
            ins = {(i.mnemonic,i.op_str) for i in v.code(fold)}
            return (("lea",f"rsi, [r14 + {reg:#x}]") in ins and
                    ("lea",f"rdi, [r14 + {registered:#x}]") in ins and
                    ("cmp",f"qword ptr [r14 + {registered:#x}], rax") in ins)
        selected = one(p for p in (folds["a"],folds["b"]) if agrees(p))
        check(selected==folds[key] and reg==(18+(599 if key=="a" else 233))*8,"swapped fold")
        evidence[key] = dict(collector=pc,parent=wrapper,other_readers=table,
                             registry=reg,registered=registered,slots=slots,fold=selected)
    pc = collectors["c"]
    parent,site = one(parents[pc])
    check(v.sizes[parent]==314 and site==parent+0x23 and operand(v,parent,0x24)==pc,"holdings parent")
    operations = [(i.mnemonic,i.op_str) for i in v.code(folds["c"])]
    for ins in (("movzx","ecx, byte ptr [r14 + 0x44]"),("cmp","byte ptr [rdx + 0x148], 0"),
                ("or","cl, byte ptr [rdx + 0x149]"),("imul","rcx, qword ptr [rcx + 0x10], 0x510")):
        check(ins in operations,"holdings filter")
    evidence["c"] = dict(collector=pc,parent=parent,fold=folds["c"])
    return evidence


def solve(v,obj):
    rt = runtime(v)
    cand = {k:match(v,p) for k,p in obj.items() if k not in PC}
    check(all(cand.values()),"unmatched peer")
    shared,proof = peers(v,obj,cand,rt)
    graphs = {k:job_graph(v,obj,cand,k,pc,shared["tls"])
              for k,pc in list(PC.items())[:3]+[("fills",one(cand["fills"]))]}
    check(len(set(g["join"] for g in graphs.values()))==4 and
          graphs["fills"]["join"]==operand(v,one(cand["fills"]),614),"join binding")
    names = alloc(v,obj,cand,rt,graphs)
    incoming = v.incoming(STARTS)
    collectors,list_callers = users(v,obj,cand,shared,graphs,incoming)
    parents = v.incoming(collectors.values())
    readers_info = readers(v,cand,collectors,parents)
    plans = {}
    for pc,key in SUBJECTS.items():
        if key=="list":
            addrs = [rt["malloc"],rt["free"],names["alloc_failure"],rt["free"],names["drop_list"],
                     rt["resume"],rt["cleanup"]]
        else:
            g = graphs[key]
            inner = [shared["registry"],shared["tls"],shared["registry"],g["join"]]
            tail = [shared["literal"],shared["location"],shared["panic"],g["cold"],g["cross"]]
            user = key!="c"
            addrs = [readers_info[key]["fold"],names["complete"] if user else names["pairs"]["c"][0],
                     shared["worker"]]
            if user:
                addrs += inner+[g["drop"]]+tail
            else:
                addrs += [rt["free"]]+inner+[rt["free"]]+tail+[g["drop"],rt["resume"],rt["cleanup"]]
        placed,fields = link(pc,obj[key],addrs)
        for f in fields:
            if f["kind"]==9:
                check(f["to"] in v.got and v.dyn[f["to"]] in v.sizes, "bad GOT slot")
                f["callee"] = v.dyn[f["to"]]
            if f["kind"]==4:
                check(f["to"] in v.sizes or f["to"] in v.plt,"bad direct callee")
        plans[hex(pc)] = dict(key=key,start=pc,placed=placed.hex(),sha256=sha(placed),fields=fields,
                              metadata=frame(v,rt,pc,obj[key]))
    return dict(target=DIGEST,omitted=v.omit,candidates=cand,runtime=rt,shared=shared,peers=proof,
                jobs=graphs,allocation=names,readers=readers_info,list_callers=list_callers,
                incoming={hex(k):vv for k,vv in incoming.items()},plans=plans)


def run(obj):
    from objects import validate
    validate(obj)
    check(sha(TARGET.read_bytes())==DIGEST,"wrong node")
    predictions = []
    for fill in (0x55,0xcc):
        exterior = View(fill,obj)
        predictions.append(solve(exterior,obj))
        del exterior
    check(predictions[0]==predictions[1],"dependence on withheld bytes")
    return predictions[0]


if __name__=="__main__":
    with open(sys.argv[1]) as f:
        json.dump(run(json.load(f, object_pairs_hook=_strict_object_pairs_265_0004)),sys.stdout,indent=2)
    print()

