"""Place IndexMap removal wrappers through independent table and cleanup witnesses."""
import argparse
from bisect import bisect_left
from collections import defaultdict
from itertools import product
import json
from pathlib import Path
import runpy
import struct

import capstone
import capstone.x86 as x86

PACKET = Path(__file__).resolve().parent
V = runpy.run_path(str(PACKET.parent/"RE-002-node115-indexmap-version-link/rebuild.py"))
A,R,F,Z,S,T,digest,fields,require,read = (V[k] for k in ("A","R","F","Z","S","T","digest","fields","require","read"))


def sources(p,args):
    require(digest((args.new/"Cargo.lock").read_bytes())==V["LOCK"],"indexmap 2.10 lock")
    def select(w):
        return w["crate"]=="indexmap" and "swap_remove" in w["source_symbol"] and w["bytes"]!=734
    compiled,ids = R["sources"](p,args,select)
    require(len(compiled)==len(p.rows)==8,"four pairs")
    pairs = {}
    for key,(obj,t,raw,refs) in list(compiled.items()):
        if "16swap_remove_full" in t.name:
            continue
        choices = []
        for name,(o,fn) in sorted(p.symbols.items()):
            if "11swap_remove17h" not in name or fn["st_size"]!=len(raw):
                continue
            if o.get_section(fn["st_shndx"]).data()!=raw:
                continue
            links = fields(o,fn)
            require([(j,k,a) for j,k,a,s in refs]==[(j,k,a) for j,k,a,s in links],"same wrapper layout")
            inner, = [s for j,k,a,s in links if "16swap_remove_full" in s.name]
            x,y = p.resolve(o,inner)
            h = digest(x.get_section(y["st_shndx"]).data())
            if h in compiled:
                choices.append((o,fn,raw,links,h))
        (o,fn,b,links,h), = choices
        compiled[key] = o,fn,b,links
        pairs[key] = h
        for r in ids:
            if r["sha256"]==key:
                r["compiled"] = T["report_name"](fn.name)
    require(len(pairs)==len(set(pairs.values()))==4,"four unique core matches")
    return compiled,ids,pairs


def widths(p,compiled,pairs):
    result = {}
    for key,core in pairs.items():
        obj,t,body,refs = compiled[core]
        op = [(i.mnemonic,i.op_str) for i in p.md.disasm(body,0)]
        counts = [n for n in (160,192) if op.count(("mov",f"edx, {hex(n)}"))==2]
        if counts:
            n, = counts
        elif ("imul","rcx, rcx, 0x78") in op:
            n = 120
        else:
            require(("shl","rcx, 5") in op and ("shl","r11, 5") in op,"96-byte bucket")
            n = 96
        result[core] = result[key] = n
    return result


def groups(p):
    # Look only outside measured bodies. The families corresponding to four
    # bucket strides have separate scalar cleanups, some with nested drops.
    offsets = {96:[0,24],120:[0,24],160:[0,32,64,88],192:[0,32,64,88,144]}
    candidates = defaultdict(dict)
    for width,n in ((160,90),(120,213),(192,117),(96,58)):
        for v in p.by_length[n]:
            if v in p.rows:
                continue
            b = read(p.text,v,n)
            ops = list(p.md.disasm(b,v))
            fields = [op.operands[1].mem.disp for op in ops if op.mnemonic=="mov" and
                      op.op_str.startswith("rsi, qword ptr [") and
                      op.operands[1].mem.base not in (x86.X86_REG_RIP,x86.X86_REG_RSP)]
            if fields!=offsets[width]:
                continue
            targets = [i.operands[0].imm for i in ops if i.mnemonic in ("call","jmp") and
                       i.operands[0].type==x86.X86_OP_IMM and i.operands[0].imm in p.frames]
            candidates[width][v] = targets
    families = []
    for a,b,c,d in product(*(candidates[w] for w in (160,120,192,96))):
        if not a<b<c<d<a+4096 or d!=c+128:
            continue
        if candidates[120][b][1:]!=candidates[96][d]*2:
            continue
        families.append({160:a,120:b,192:c,96:d})
    require(len(families)==2,"two complete cleanup groups")
    return families,candidates


def contexts(p,args):
    previous = {w["start"]:w for w in json.loads((args.vd/"windows.json").read_bytes())["records"]
                if w["crate"]=="indexmap" and "swap_remove_full" in w["source_symbol"] and w["bytes"]==734}
    edges,external,calls,sets,components,bridges,enclosed = A["groups"](p,R["PATHS"],previous)
    anchor = R["RAW"],1886,29
    loc = R["CORE"],75,10
    witnesses = defaultdict(list)
    for q,fn,dst in edges[loc]:
        pair = read(p.text,q-7,14)
        if q-7<fn or pair[:3]!=b"\x48\x8d\x3d" or pair[7:10]!=b"\x48\x8d\x15":
            continue
        literal = q+struct.unpack_from("<i",pair,3)[0]
        if p.ro[literal-p.base:literal-p.base+15]==b"index not found":
            witnesses[dst].append((q-7,fn,literal))
    sites = sorted(edges[anchor])
    left,right = min(p.rows),max(v for v in p.rows if p.frames[v]-v>700)
    before,after = sites[bisect_left(sites,(left,))-1],sites[bisect_left(sites,(right,))]
    require(before[2]==after[2] and before[1]!=after[1],"outside group")
    table = sets[components[before[2]]]
    messages = witnesses[table[loc]]
    msg, = {v for _,_,v in messages}
    return table,msg,dict(before=before,after=after,messages=messages)


def stack_address(ops,j):
    prev, = [i for i in ops if i.address+i.size==j-1]
    return ((prev.mnemonic,prev.op_str)==("mov","rdi, rsp") or
            prev.mnemonic=="lea" and prev.op_str.startswith("rdi, [rsp + "))


def insertions(p,args,table,options):
    windows = defaultdict(list)
    registry = {r["start"]:r for r in json.loads(args.registry.read_bytes())["windows"]}
    for w in json.loads((args.vd/"windows.json").read_bytes())["records"]:
        if w["crate"]=="indexmap" and "11insert_full17h" in w["source_symbol"]:
            windows[w["source_body_sha256"]].append(w)
    chosen,proof = {},[]
    for name,(obj,fn) in sorted(p.symbols.items()):
        if "11insert_full17h" not in name or "hl_w20_vd_libc-" not in obj.filename or fn["st_info"]["type"]!="STT_FUNC":
            continue
        body = obj.get_section(fn["st_shndx"]).data()
        key = digest(body)
        if key not in windows:
            continue
        refs = fields(obj,fn)
        drops,locs = [],[]
        for j,k,a,s in refs:
            if k==4 and s.name!="_Unwind_Resume":
                o,t = p.resolve(obj,s)
                sec = o.get_section(t["st_shndx"])
                if "drop_in_place" in sec.name:
                    drops.append((j,T["report_name"](s.name),digest(sec.data())))
        if len(drops)!=3 or not any(tag in drops[0][1] for tag in ("..Big$GT$","..E5$GT$")):
            continue
        ops = list(p.md.disasm(body,0))
        op = [(i.mnemonic,i.op_str) for i in ops]
        counts = [n for n in (160,192) if op.count(("mov",f"edx, {hex(n)}"))==1 and
                  op.count(("mov",f"edx, {hex(n-16)}"))==3]
        if counts:
            width, = counts
        elif ("imul","rbx, rax, 0x78") in op and ("imul","rcx, r13, 0x78") in op:
            width = 120
        else:
            require(("lea","r14, [rdi + rdi*2]") in op and ("shl","r14, 5") in op,"insert stride")
            width = 96
        role, = {(n,h) for j,n,h in drops}
        require([stack_address(ops,j) for j,n,h in drops]==[True,width in (96,120),False],"stack cleanup first")
        for j,k,a,s in refs:
            if k!=2:
                continue
            o,t = p.resolve(obj,s)
            if o.get_section(t["st_shndx"]).name.startswith(".data.rel.ro"):
                loc = V["key_for"](p,obj,s)
                if loc in table:
                    locs.append((j,loc))
        require(len(locs)>=3,"repeated source locations")
        evidence = []
        masked = {j+t for j,k,a,s in refs for t in range(4)}
        for w in windows[key]:
            v = w["start"]
            r = registry[v]
            native = read(p.text,v,len(body))
            require(v not in p.rows and w["id"]==r["id"] and
                    all(v>=p.frames[t] or w["end"]<=t for t in p.rows),"outside only")
            require(w["end"]==r["end"]==p.frames[v]==v+len(body) and len(body)==fn["st_size"] and
                    key==r["source"]["body_sha256"] and digest(native)==r["target_body_sha256"],"insertion evidence")
            require([(j,k,a,4) for j,k,a,s in refs]==[(a["offset"],a["kind"],a["addend"],a["width"])
                    for a in w["relocations"]] and all(a==-4 for j,k,a,s in refs),"insertion fields")
            require(all(b==native[i] or i in masked for i,b in enumerate(body)),"fixed bytes")
            def dst(j):
                return v+j+4+struct.unpack_from("<i",native,j)[0]
            related, = {dst(j)==table[loc] for j,loc in locs}
            require(all(R["descriptor"](p,dst(j))==loc for j,loc in locs),"source path and line")
            stack,a,b = [dst(j) for j,n,h in drops]
            require(all(body[j-1]==0xe8 and dst(j) in p.frames and dst(j) not in p.rows for j,n,h in drops)
                    and a==b and (a!=stack)==(width==192),"repeated cleanup role")
            if width==192:
                require(p.frames[stack]-stack==p.frames[a]-a==117,"distinct same-size cleanups")
            if related:
                require(width not in chosen and stack in options[width] and a in options[width],"local group")
                chosen[width] = stack,role
            evidence.append(dict(id=w["id"],va=v,length=len(body),target_sha256=digest(native),
                                 local=related,descriptors=[dict(offset=j,target=dst(j)) for j,loc in locs],
                                 calls=[dict(offset=j,target=dst(j),stack=stack_address(ops,j)) for j,n,h in drops]))
        require(sorted(e["local"] for e in evidence)==[False,True],"independent comparison group")
        proof.append(dict(width=width,member=obj.filename,symbol=T["report_name"](name),source_sha256=key,
                          source_drop=role,observations=evidence))
    require(len(chosen)==len(proof)==4,"four stride witnesses")
    return chosen,proof


def controls(p,tests):
    result = []
    for v,field,dst in tests:
        j = field["offset"]
        alternate = struct.pack("<i",dst+field["addend"]-v-j)
        result.append(dict(id=p.rows[v]["id"],offset=j,other=dst,encoded=alternate.hex(),
                           rejected=read(p.text,v+j,4)!=alternate))
    return result


def compare(args):
    p = S["Placement"](args.deps)
    p.md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    p.md.detail = True
    compiled,ids,pairs = sources(p,args)
    elf = p.text.elffile
    syms = elf.get_section_by_name(".dynsym")
    p.imports["memmove"], = [r["r_offset"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                            if r["r_info_type"]==6 and syms.get_symbol(r["r_info_sym"]).name=="memmove"]
    strides = widths(p,compiled,pairs)
    families,options = groups(p)
    table,msg,anchors = contexts(p,args)
    cleanup,proof = insertions(p,args,table,options)
    predicted,tests,negatives = {},[],{}
    first,first_tests = {},[]
    for v,row in sorted(p.rows.items()):
        key = row["source"]["body_sha256"]
        obj,t,body,refs = compiled[key]
        links,initial = [],[]
        for ref in refs:
            j,k,a,s = ref
            if k==4 and s.name!="_Unwind_Resume":
                owner,fn = p.resolve(obj,s)
                sec = owner.get_section(fn["st_shndx"])
                if "drop_in_place" in sec.name:
                    width = strides[key]
                    earlier = min(families,key=lambda family:abs(family[width]-v))[width]
                    initial.append(F["field"](ref,"outside cleanup",earlier,width))
                    first_tests.extend((v,initial[-1],dst) for dst in sorted(options[width]) if dst!=earlier)
                    chosen,role = cleanup[width]
                    require(stack_address(list(p.md.disasm(body,0)),j) and
                            role==(T["report_name"](s.name),digest(sec.data())),"identical compiled stack role")
                    links.append(F["field"](ref,"outside stack cleanup",chosen,width))
                    tests.extend((v,links[-1],dst) for dst in sorted(options[width]) if dst!=chosen)
                    negatives[v] = dict(source_sha256=digest(sec.data()),source_size=sec["sh_size"],target=chosen,
                                        length=p.frames[chosen]-chosen,
                                        target_sha256=digest(read(p.text,chosen,p.frames[chosen]-chosen)))
                else:
                    _,y,(addr,) = p.function(obj,s)
                    require("swap_remove_full" in y.name or "erase_index" in y.name or "4hash17h" in y.name,"callee")
                    links.append(F["field"](ref,"callee",addr,T["report_name"](y.name)))
                    initial.append(links[-1])
                continue
            links.append(V["link"](p,obj,ref,table,msg,{}))
            initial.append(links[-1])
        first[v] = initial,[]
        predicted[v] = links,[]
    inputs = dict(baseline_sha256=Z["REGISTRY"],census=R["CENSUS"],lock=V["LOCK"],templates=ids,pairs=pairs,
                  groups=families,widths=strides,external=anchors,controls=controls(p,tests),different=negatives,
                  outside_insertions=proof,initial_controls=controls(p,first_tests))
    require(all(c["rejected"] for c in inputs["controls"]),"all other cleanup targets reject")
    score = Z["X"]["score"]
    previous = score(p,compiled,first,[],inputs)
    failed = json.loads(previous["partial-comparison.json"])["rejected"]
    require(len(failed)==5,"preserve nearest-group failures")
    result = score(p,compiled,predicted,failed,inputs)
    require(not result["partial-code.bin"],"eight complete callers")
    for file in ("partial-code.bin","partial-comparison.json"):
        result["initial-"+file] = previous[file]
    return result


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("vd",type=Path)
    parser.add_argument("new",type=Path)
    parser.add_argument("archives",type=Path)
    parser.add_argument("deps",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
