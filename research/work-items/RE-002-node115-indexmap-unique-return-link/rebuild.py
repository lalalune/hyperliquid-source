"""Separate identical IndexMap insertion shapes using outside Option return layouts."""
from bisect import bisect_right
from collections import defaultdict
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone
import capstone.x86 as x86

PACKET = Path(__file__).resolve().parent
P = runpy.run_path(str(PACKET.parent/"RE-002-node115-indexmap-unique-payload-link/rebuild.py"))
Y = P["Y"]
contiguous = P["contiguous"]
W = Y["I"]["U"]
V = W["V"]
instructions,cleanup = Y["instructions"],Y["cleanup"]
A,R,F,Z,S,T,digest,fields,require,read = (V[k] for k in ("A","R","F","Z","S","T","digest","fields","require","read"))
RAW = R["RAW"]


def sources(p,args):
    require(digest((args.new/"Cargo.lock").read_bytes())==V["LOCK"],"indexmap 2.10 lock")
    def select(w):
        return w["crate"]=="indexmap" and "insert_unique" in w["source_symbol"] and w["bytes"]==955
    compiled,ids = R["sources"](p,args,select)
    require(len(compiled)==2 and len(p.rows)==3,"three unique insertions")
    p.excluded = {w["start"] for w in json.loads((args.vd/"windows.json").read_bytes())["records"]
                  if w["crate"]=="indexmap" and any(s in w["source_symbol"] for s in
                  ("swap_remove","insert_unique","11insert_full17h"))}
    require(p.rows.keys()<=p.excluded,"observations exclude all measured callers")
    return compiled,ids


def layouts(p):
    import subprocess
    import tempfile
    from elftools.elf.elffile import ELFFile

    command = ["rustc","+1.95.0"]
    version = subprocess.check_output(command+["-vV"],text=True)
    require("rustc 1.95.0 " in version and "host: x86_64-unknown-linux-gnu" in version,"compiler")
    results = {}
    with tempfile.TemporaryDirectory() as directory:
        obj = Path(directory)/"returns.o"
        subprocess.run(command+["--edition=2024","-C","opt-level=3","--crate-type=lib",
                                "--emit=obj","returns.rs","-o",str(obj)],cwd=PACKET,check=True)
        with obj.open("rb") as stream:
            elf = ELFFile(stream)
            for name in ("byte","header","words","small_words"):
                raw = elf.get_section_by_name(".text."+name).data()
                idx,store,ret = p.md.disasm(raw,0)
                require(idx.mnemonic=="mov" and idx.op_str=="qword ptr [rdi], rsi" and
                        store.mnemonic=="mov" and store.operands[0].mem.base==x86.X86_REG_RDI and
                        store.operands[1].type==x86.X86_OP_IMM and ret.mnemonic=="ret","compiler return layout")
                results[name] = dict(body=raw.hex(),offset=store.operands[0].mem.disp,
                                     size=store.operands[0].size,value=store.operands[1].imm)
    return dict(compiler=version,source_sha256=digest((PACKET/"returns.rs").read_bytes()),layouts=results)


def caller(p,records):
    shapes = []
    for site in records:
        v = site["va"]
        code,ops = instructions(p,v)
        j = site["offset"]
        before = [op for op in ops if j-72<=op.address-v<j]
        after = [op for op in ops if j<op.address-v<j+245]
        if contiguous(before,["mov qword ptr [rsp + 0x28], 0","xorps xmm0, xmm0",
                "movups xmmword ptr [rsp + 0x38], xmm0"]) and contiguous(after,
                ["mov qword ptr [rcx], rsi","mov qword ptr [rcx + 8], rdx",
                 "mov qword ptr [rcx + 0x10], r14","mov qword ptr [rcx + 0x18], rbx"]):
            require(contiguous(before,["lea r9, [rsp + 0x28]"]) and
                    contiguous(after,["mov esi, 1","mov qword ptr [rcx], rsi"]),"header states")
            shape = "header"
        elif contiguous(before,["movabs rax, 0x3ff0000000000000"]):
            lea, = [i for i in before if i.mnemonic=="lea" and i.op_str.startswith("r9, [rsp + ")]
            start = lea.operands[1].mem.disp
            require(contiguous(before,[f"mov qword ptr [rsp + {start:#x}], rax",
                    f"mov byte ptr [rsp + {start+8:#x}], 1",
                    f"mov dword ptr [rsp + {start+16:#x}], 0"]),"initialized byte after double")
            shape = "byte"
        else:
            require(contiguous(before,["lea r9, [rsp + 0xc0]"]) and
                    all(any(op.mnemonic in ("movdqa","movaps") and op.op_str==f"xmmword ptr [rsp + {h}], xmm0"
                            for op in before) for h in ("0xc0","0xd0")),"32-byte initialization")
            require(any(op.mnemonic=="shl" and op.op_str.endswith(", 6") for op in after),"64-byte stride")
            shape = "words"
        site["shape"] = shape
        shapes.append(shape)
    shape, = set(shapes)
    if shape=="words":
        require(len({r["va"] for r in records})==2,"two independent 64-byte consumers")
        for v in sorted({r["va"] for r in records}):
            _,ops = instructions(p,v)
            first = min(r["offset"] for r in records if r["va"]==v)
            updates = [i for i in ops if first<i.address-v<first+215]
            for field in ("","+ 8","+ 0x10","+ 0x18"):
                dest = "[r12"+(" "+field if field else "")+"]"
                require(contiguous(updates,["mov qword ptr "+dest+", rax"]),"four qword updates")
    return shape


def stores(p,event,layout):
    v = event["va"]
    _,ops = instructions(p,v)
    out = []
    for j,op in enumerate(ops):
        if op.mnemonic!="mov" or op.operands[0].type!=x86.X86_OP_MEM:
            continue
        to,src = op.operands
        if to.mem.base not in (x86.X86_REG_RAX,x86.X86_REG_RCX) or to.mem.index:
            continue
        if src.type==x86.X86_OP_IMM:
            value = src.imm
        elif op.op_str in ("qword ptr [rax + 8], rcx","dword ptr [rax + 8], ecx",
                          "qword ptr [rcx + 8], rax","dword ptr [rcx + 8], eax"):
            register = "ecx" if to.mem.base==x86.X86_REG_RAX else "eax"
            prior = ops[max(0,j-30):j]
            if not (contiguous(prior,["xor "+register+", "+register]) and
                    contiguous(prior,["mov "+register+", 1"])):
                continue
            value = 0
        elif op.op_str=="qword ptr [rax + 8], r15" and contiguous(ops[:j],
                ["movabs r15, 0x8000000000000000"]):
            out.append(dict(shape="sentinel",offset=op.address-v,instruction=op.op_str))
            continue
        else:
            continue
        for name,test in layout.items():
            if (to.mem.disp,to.size,value)==(test["offset"],test["size"],test["value"]):
                out.append(dict(shape=name,offset=op.address-v,instruction=op.op_str))
    return out


def predict(p,v,item,layout,records):
    obj,t,body,refs = item
    h = W["roles"](p,obj,refs)
    keys = {V["key_for"](p,obj,s) for j,k,a,s in refs if k==2}
    require(len(keys)==6,"six locations")
    table,finish,sides = P["neighborhood"](p,v,h["finish_grow"]["hits"],keys)
    options,grows = P["profile"](p,h,keys,table)
    shape = caller(p,records)
    classifications = {}
    for s,events in options.items():
        for e in events:
            e["stores"] = stores(p,e,layout)
        names = [store["shape"] for e in events for store in e["stores"]]
        require(names and len(set(names))==1,"one observed layout per slot "+str((hex(s),names)))
        classifications[s] = names[0]
    slot, = [s for s,x in classifications.items() if x==shape]
    require(sum(bool(e["stores"]) for e in options[slot])>=2,"multiple paired return witnesses")
    targets = dict(reserve_rehash=slot,grow_one=slot-8,finish_grow=finish)
    links,controls = [],[]
    for ref in refs:
        j,k,a,s = ref
        roles = [r for r,x in h.items() if j in x["fields"]]
        if not roles:
            links.append(V["link"](p,obj,ref,table,None,{}))
            continue
        name, = roles
        dst = targets[name]
        links.append(F["field"](ref,name,dst,h[name]["sha256"]))
        candidates = set(options) if name=="reserve_rehash" else grows if name=="grow_one" else set(h[name]["hits"])
        for alt in sorted(candidates-{dst}):
            encoded = struct.pack("<i",alt+a-v-j)
            controls.append(dict(offset=j,other=alt,encoded=encoded.hex(),rejected=read(p.text,v+j,4)!=encoded))
    return links,dict(helpers=h,brackets=sides,paired=options,classifications=classifications,
                      shape=shape,consumers=records),controls


def compare(args):
    p = S["Placement"](args.deps)
    compiled,ids = sources(p,args)
    p.md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    p.md.detail = True
    W["outside"](p)
    probes = layouts(p)
    incoming = P["callers"](p,p.rows)
    predicted,proof,controls = {},{},{}
    for v,row in sorted(p.rows.items()):
        links,proof[v],controls[v] = predict(p,v,compiled[row["source"]["body_sha256"]],probes["layouts"],incoming[v])
        predicted[v] = links,[]
    inputs = dict(templates=ids,lock=V["LOCK"],census=R["CENSUS"],baseline_sha256=Z["REGISTRY"],
                  controls=controls,anchors=proof,probes=probes)
    result = Z["X"]["score"](p,compiled,predicted,[],inputs)
    require(not result["partial-code.bin"],"all complete")
    require(all(t["rejected"] for group in controls.values() for t in group),"alternate placements")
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
