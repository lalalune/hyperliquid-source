"""Place hashbrown insertions from external reserve and hash pairs against node 115."""
import argparse
from bisect import bisect_right
import json
from pathlib import Path
import re
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
H = runpy.run_path(str(PACKET.parent/"RE-002-node115-hashbrown-seed-link/rebuild.py"))
F,Z,S,T,digest,fields,require,read,W4,W4_RECORDS,W4_CODE = (
    H[k] for k in ("F","Z","S","T","digest","fields","require","read","W4","W4_RECORDS","W4_CODE"))
LOCK = "e1816dc1d858037ab3d1ec08ceac4c05aa40065b36db2c2932586414fc230e22"
MANIFEST = "3c9691bb559bcd866e48787fa5c85c615fdf5f7fc40ff359a58faaa64692c3e4"
HARNESS = PACKET.parent/"RE-002-node115-thinlto-wave3-census/w3_alloy25"


def sources(p,args):
    lock = HARNESS/"Cargo.lock"
    require(digest(lock.read_bytes())==LOCK and digest(lock.with_name("Cargo.toml").read_bytes())==MANIFEST,
            "locked W3 Alloy harness")
    raw = (W4/"bodies.bin").read_bytes()
    records = (W4/"census.json").read_bytes()
    prior = args.registry.read_bytes()
    require(digest(records)==W4_RECORDS and digest(raw)==W4_CODE and digest(prior)==Z["REGISTRY"],"census inputs")
    reg = {r["start"]:r for r in json.loads(prior)["windows"]}
    p.rows,wanted,originals = {},{},{}
    p.omit = {w["start"] for w in json.loads(records)["records"] if w["crate"]=="hashbrown"}
    for w in json.loads(records)["records"]:
        v = w["start"]
        size = w["end"]-v
        if w["crate"]!="hashbrown" or size not in (410,424):
            continue
        r = reg[v]
        body = raw[w["source_offset"]:w["source_offset"]+size]
        key = digest(body)
        require(r["id"]==f"node115-w4-thinlto-vendored-crates-{v:x}" and r["end"]==p.frames[v]==w["end"] and
                key==w["source_body_sha256"]==r["source"]["body_sha256"]!=r["target_body_sha256"]==w["target_body_sha256"],
                "original registered section")
        layout = [(x["offset"],x["kind"],x["addend"]) for x in w["relocations"]]
        require(wanted.setdefault(key,layout)==layout and all(x["width"]==4 for x in w["relocations"]),"field layout")
        p.rows[v] = dict(r,alternate_id=r["id"])
        originals[r["id"]] = dict(versions=w["candidate_versions"],symbol=w["symbol"])
    names = ("thinlto_w3_alloy25","revm_database-","revm_precompile-","foldhash-","hashbrown-",
             "alloy_rpc_types_eth-","alloy_eip7928-","core-","alloc-")
    paths = [f for f in sorted(args.deps.glob("thinlto_w3_alloy25-*.rcgu.o")) if f.name.split(".")[1].startswith(names)]
    p.symbols,_ = T["objects"](paths)
    compiled = {}
    for name,(obj,t) in sorted(p.symbols.items()):
        if t["st_info"]["type"]!="STT_FUNC":
            continue
        body = obj.get_section(t["st_shndx"]).data()
        key = digest(body)
        if key not in wanted:
            continue
        refs = fields(obj,t)
        require(t["st_size"]==len(body) and not t["st_value"] and
                [(j,k,a) for j,k,a,s in refs]==wanted[key] and all(body[j:j+4]==bytes(4) for j,k,a,s in refs),
                "compiler extent and raw fields")
        compiled.setdefault(key,(obj,t,body,refs))
    require(len(p.rows)==4 and set(compiled)==set(wanted) and len(wanted)==2,"two insertion templates")
    return compiled,originals


def outside(p):
    code,base = bytearray(p.text.data()),p.text["sh_addr"]
    frames = sorted(p.frames)
    for v in p.rows:
        code[v-base:p.frames[v]-base] = bytes(p.frames[v]-v)
    callers = {v:[] for v in p.rows}
    for m in re.finditer(b"\xe8",code):
        q = base+m.start()
        dst = q+5+struct.unpack_from("<i",code,m.end())[0]
        if dst not in p.rows:
            continue
        fn = frames[bisect_right(frames,q)-1]
        if fn in p.rows or q+5>p.frames[fn]:
            continue
        ops = disassemble(p,fn)
        if ops.get(q)==("call",hex(dst)):
            callers[dst].append((fn,q,ops))
    return callers


def disassemble(p,fn):
    require(fn not in p.rows,"outside callee")
    return {i.address:(i.mnemonic,i.op_str) for i in p.md.disasm(read(p.text,fn,p.frames[fn]-fn),fn)}


def direct_calls(ops):
    return [(q,int(dst,16)) for q,(op,dst) in ops.items() if op=="call" and dst.startswith("0x")]


def indirect_pair(p,sites):
    matched = []
    for fn,q,ops in sites:
        for site,(op,dst) in ops.items():
            if not q<site<=q+96 or op!="call" or not dst.startswith("qword ptr [rip ") or ops.get(site-5)!=("mov","ecx, 1"):
                continue
            slot = site+6+struct.unpack("<i",read(p.text,site+2,4))[0]
            reg = ops.get(q-6)
            same = reg in (("mov","rdi, r13"),("mov","rdi, r14")) and reg==ops.get(site-8)
            matched.append(dict(va=fn,insert=q,reserve=site,slot=slot,same_argument=same))
    if matched:
        require(any(x["same_argument"] for x in matched) and len({x["va"] for x in matched})>=2 and len({x["slot"] for x in matched})==1,"paired outside callers")
    return matched


def field_destination(p,v,ref):
    j,k,a,s = ref
    require(v not in p.rows and v+j+4<=p.frames[v],"disjoint field")
    return v+j-a+struct.unpack("<i",read(p.text,v+j,4))[0]


def hash_family(p,obj,refs,seed,slot):
    h,t,hits = p.function(obj,refs[0][-1])
    first,last = fields(h,t)
    require(t["st_size"]==106 and first[-1].name==seed["static"] and len(hits)==9,"hash_one family")
    x,y = p.resolve(obj,refs[-1][-1])
    orig = x.get_section(y["st_shndx"]).data()
    reserve = p.got[slot]
    require(p.slot_for(reserve)==slot and reserve not in p.rows,"unique outside reserve")
    proof = dict(slot=slot,va=reserve,length=p.frames[reserve]-reserve,compiler_length=len(orig),
                 compiler_sha256=digest(orig),target_sha256=digest(read(p.text,reserve,p.frames[reserve]-reserve)))
    if proof["length"]==1738:
        x,y = next((o,t) for name,(o,t) in p.symbols.items() if "14reserve_rehash17h" in name and
                   t["st_size"]==1738 and o.filename.split(".")[1].startswith("alloy_eip7928-"))
        require(p.function(x,y)[2]==[reserve],"separate alloy_eip7928 reserve")
        proof["alternate"] = y.name
    else:
        require(proof["length"]==len(orig)+3,"different reserve specialization")
    rr = [r for r in fields(x,y) if r[1]==4 and "4core5array" in r[-1].name]
    ref, = rr
    a,b,inner = p.function(x,ref[-1])
    long, = fields(a,b)
    require(b["st_size"]==127 and "hash_bytes_long" in long[-1].name,"array hash")
    _,_,(large,) = p.function(a,long[-1])
    candidates = [v for v in inner if field_destination(p,v,long)==p.slot_for(large)]
    edge, = [(q,dst) for q,dst in direct_calls(disassemble(p,reserve)) if dst in candidates]
    eligible = []
    for v in hits:
        if field_destination(p,v,first)==seed["slot"] and field_destination(p,v,last) in candidates:
            eligible.append(v)
    require(eligible,"same array hash")
    proof.update(hashes=sorted(hits),array_matches=sorted(candidates),eligible=sorted(eligible),outside_hash_call=edge)
    return proof


def separate(p,body,obj,refs,sites):
    # The last caller passes a 20-byte key copied from the same stack pointer
    # used in an inlined hash call. Its other table has 40-byte entries.
    (fn,q,ops), = sites
    require(len(body)==410 and ops[q-27]==("mov","rcx, qword ptr [rsp + 8]") and
            ops[q-22]==("mov","eax, dword ptr [rcx + 0x10]") and
            ops[q-15]==("movdqu","xmm0, xmmword ptr [rcx]") and ops[q-5]==("lea","rsi, [rsp + 0x10]"),
            "same 16+4 byte key")
    one, = [(u,dst) for u,dst in direct_calls(ops) if u<q and
            ops.get(u-5)==("mov","rsi, qword ptr [rsp + 8]") and ops.get(u+11)==("shr","rbp, 0x39")]
    site,hash_va = one
    require(hash_va not in p.rows and p.frames[hash_va]-hash_va==325,"external hash")
    x,y = p.resolve(obj,refs[-1][-1])
    raw = x.get_section(y["st_shndx"]).data()
    capacity, = [r[-1] for r in fields(x,y) if r[0]==115 and r[1]==4]
    _,named,families = p.function(x,capacity)
    require("22fallible_with_capacity" in named.name,"matching source capacity section")
    nearby = min(families,key=lambda addr:abs(addr-fn))
    # Enumerate the entire set of indirect callees using this capacity helper.
    choices = []
    for slot,addr in sorted(p.got.items()):
        if addr in p.rows or addr not in p.frames:
            continue
        data = read(p.text,addr,p.frames[addr]-addr)
        if not any(addr+m.start()+5+struct.unpack_from("<i",data,m.end())[0]==nearby
                   for m in re.finditer(b"\xe8",data[:-4])):
            continue
        callee = disassemble(p,addr)
        edges = direct_calls(callee)
        hashes = [u for u,dst in edges if dst==hash_va]
        if len(hashes)!=2:
            continue
        call, = [u for u,dst in edges if dst==nearby]
        op,src = callee[call-8]
        require(op=="mov" and src.startswith("esi, "),"entry stride")
        choices.append(dict(va=addr,slot=slot,stride=int(src.split(", ")[1],0),hashes=hashes,capacity=call))
    require({r["stride"] for r in choices}=={20,32,40},"three distinct element widths")
    width, = [20 for ins in p.md.disasm(body,0) if ins.mnemonic=="movdqu" and
              ins.op_str=="xmmword ptr [rdx + rax*4 - 0x14], xmm0"]
    chosen, = [r for r in choices if r["stride"]==width]
    addr = chosen["va"]
    original_hash = p.function(obj,refs[0][-1])[1]
    require(original_hash["st_size"]==106 and len(raw)==820 and p.frames[addr]-addr==1265,
            "different optimized hash and reserve helpers")
    return dict(caller=fn,insert=q,site=site,hash=hash_va,families=families,capacity=nearby,
                source_hash_length=106,hash_length=325,compiler_length=len(raw),compiler_sha256=digest(raw),
                va=addr,length=p.frames[addr]-addr,target_sha256=digest(read(p.text,addr,p.frames[addr]-addr)),
                options=choices,slot=chosen["slot"],stride=width)


def compare(args):
    p = S["Placement"](args.deps)
    p.md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    compiled,originals = sources(p,args)
    seed_slot,seed = H["seed"](p)
    # Use the compiler's xmm0 shuffle for discovery. Both source templates
    # reference the very same .rodata.cst16 value.
    obj,t,raw,refs = next(w for w in compiled.values() if len(w[2])==424)
    vector,proof = H["shuffle"](p,obj,refs[1],raw)
    callers = outside(p)
    predicted,pairs,tests = {},{},[]
    for v,row in sorted(p.rows.items()):
        obj,t,body,refs = compiled[row["source"]["body_sha256"]]
        literal,options = p.literal(*p.resolve(obj,refs[1][-1]))
        require(literal.hex()==proof["value"] and vector in options,"same marker")
        ties = indirect_pair(p,callers[v])
        if ties:
            slot = ties[0]["slot"]
            family = hash_family(p,obj,refs,seed,slot)
            chosen = min(family["eligible"],key=lambda q:abs(q-v))
            pairs[v] = dict(callers=ties,reserve=family)
            controls = family["hashes"]
        else:
            separate_map = separate(p,body,obj,refs,callers[v])
            slot,chosen = separate_map["slot"],separate_map["hash"]
            controls = p.function(obj,refs[0][-1])[2]
            pairs[v] = dict(special=separate_map)
        links = [F["field"](refs[0],"hash",chosen,slot),F["field"](refs[1],"vector",vector,literal.hex()),
                 F["field"](refs[2],"reserve",slot,p.got[slot])]
        predicted[v] = links,[]
        if not ties:
            tests.extend((v,links[2],item["slot"]) for item in separate_map["options"] if item["slot"]!=slot)
        tests.extend((v,links[0],dst) for dst in controls if dst!=chosen)
        tests.extend((v,links[1],dst) for dst in options if dst!=vector)
    slots = {links[2]["destination"] for links,_ in predicted.values()}
    require(len(slots)==4,"distinct reserve destinations")
    for v,row in p.rows.items():
        field = predicted[v][0][2]
        tests.extend((v,field,dst) for dst in sorted(slots) if dst!=field["destination"])
        raw = compiled[row["source"]["body_sha256"]][2]
        row["original_equal"] = sum(a==b for a,b in zip(raw,read(p.text,v,len(raw)),strict=True))
    rejected = []
    for v,field,dst in tests:
        j = field["offset"]
        data = struct.pack("<i",dst+field["addend"]-v-j)
        rejected.append(dict(id=p.rows[v]["id"],offset=j,other=dst,encoded=data.hex(),
                             rejected=read(p.text,v+j,4)!=data))
    inputs = dict(baseline_sha256=Z["REGISTRY"],wave4=W4_RECORDS,source_archive=W4_CODE,lock=LOCK,manifest=MANIFEST,
                  representatives=originals,seed=seed,pairs=pairs,vector=proof,controls=rejected)
    result = Z["X"]["score"](p,compiled,predicted,[],inputs)
    require(len(rejected)==143 and all(c["rejected"] for c in rejected) and
            len(json.loads(result["linked-comparison.json"])["records"])==4 and
            json.loads(result["partial-comparison.json"])["all_fields"]==dict(placed=12,relocations=12,unresolved=0),
            "four complete insertion sections")
    return result


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("deps",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
