"""Rebuild all four short DUP methods and verify their placement via disjoint stack slots."""
import argparse
from collections import defaultdict
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import struct
import sys

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT/"tools"))
from fde_extents import eh_frame_records

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REGISTRY = "f432db0858df29a16f90833e0eaf449b66076f2895a1592e40d846d6366cb330"
W18 = PACKET.parent/"RE-002-node115-revm-alloy-wave18-census"
CENSUS = "df785fc8764955987133ae83b1817838a1933d2d640e14fd69030b0a241640f7"
INPUTS = {
    "Cargo.lock":"f148f9b5526daa2eb315d399272ecc31660fd3ed938442ebb70e14f7968caa23",
    "Cargo.toml":"8ce765166be38e8b39c68414854c934305e3e04b2acd9be8d176521427fa7907",
    "src/main.rs":"9ba7b693ba67935cdafe82414beef8e7d0651ffa6c10b0af4ef8a80352ad3e8f"
}


def require(ok,message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def sources(args):
    require(all(digest((args.harness/f).read_bytes())==h for f,h in INPUTS.items()),"Wave 3 inputs")
    methods,proof = {},{}
    for path in sorted(args.deps.glob("thinlto_w3_revm41-*.thinlto_w3_revm41.*.rcgu.o")):
        raw = path.read_bytes()
        if raw[:4]!=b"\x7fELF" or b"5stack3dup17h" not in raw:
            continue
        elf = ELFFile(BytesIO(raw))
        for fn in elf.get_section_by_name(".symtab").iter_symbols():
            if not fn.name.startswith("_ZN16revm_interpreter12instructions5stack3dup17h"):
                continue
            if fn["st_info"]["type"]!="STT_FUNC" or not isinstance(fn["st_shndx"],int):
                continue
            sec = elf.get_section(fn["st_shndx"])
            code = sec.data()
            require(sec.name==".text."+fn.name and fn["st_value"]==0 and fn["st_size"]==len(code)
                    and elf.get_section_by_name(".rela"+sec.name) is None,"complete independent method")
            require(code[:7]==bytes.fromhex("488b4730488d48") and code[8:11]==bytes.fromhex("4881f9"),
                    "qword length, subtraction and compare")
            depth = -struct.unpack_from("<b",code,7)[0]
            require(depth not in methods and struct.unpack_from("<I",code,11)[0]==1023-depth,
                    "lower and upper bounds agree")
            require(len(code)==(58 if depth<=4 else 64),"short versus long displacement")
            methods[depth] = code
            proof[depth] = dict(symbol=re.sub(r"\.llvm\.\d+$","",fn.name),member=path.name,
                                length=len(code),sha256=digest(code))
    require(set(methods)==set(range(1,17)),"all sixteen stack depths")
    return methods,proof


def tables(elf,frames,methods,read):
    source = (W18/"census.json").read_bytes()
    require(digest(source)==CENSUS,"Wave 18")
    report = json.loads(source)
    archive = (W18/"bodies.bin").read_bytes()
    require(report["target_sha256"]==TARGET and digest(archive)==report["bodies_bin_sha256"],"census bytes")
    rel = {r["r_offset"]:r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
           if r["r_info_type"]==8}
    slots = defaultdict(set)
    for slot,v in rel.items():
        slots[v].add(slot)
    witnesses = {}
    for w in report["windows"]:
        if w["crate"]!="revm-interpreter" or "5stack" not in w["source_symbol"]:
            continue
        v = w["start"]
        if not any(tag in w["source_symbol"] for tag in ("4push17h","3dup17h","4swap17h")):
            continue
        off,n = w["source_body_offset"],w["source_body_len"]
        if w["bytes"]==n and w["end"]==frames[v]["end"]==v+n and archive[off:off+n]==read(v,n):
            witnesses[v] = w
    # Use only disjoint PUSH1..32, DUP5..16 and SWAP1..16 slots to identify each table.
    checks = {}
    for op in (*range(0x60,0x80),*range(0x84,0xa0)):
        tag = "4push17h" if op<0x80 else "3dup17h" if op<0x90 else "4swap17h"
        valid = [v for v,w in witnesses.items() if tag in w["source_symbol"]]
        if 0x84<=op<0x90:
            valid = [v for v in valid if read(v,64)==methods[op-0x7f]]
        checks[op] = {slot-8*op for v in valid for slot in slots[v]}
    candidates = sorted(set.intersection(*checks.values()))
    require(len(candidates)==5,"five independently located dispatch tables")
    proof = []
    by_dest = defaultdict(list)
    for base in candidates:
        outside = [witnesses[rel[base+8*op]] for op in checks]
        require(len({w["start"] for w in outside})==60,"sixty distinct surrounding slots")
        proof.append(dict(base=base,witnesses=[w["id"] for w in outside]))
        for depth in range(1,5):
            slot = base+8*(0x7f+depth)
            v = rel[slot]
            require(v not in witnesses,"unmeasured dispatch entry")
            by_dest[v].append((depth,slot))
    require(len(by_dest)==12 and all(slots[v]=={s for d,s in refs} for v,refs in by_dest.items()),
            "all twenty references covered")
    return by_dest,proof


def compare(args):
    methods,symbols = sources(args)
    registry = args.registry.read_bytes()
    require(digest(registry)==REGISTRY,"pinned baseline")
    occupied = [(r["start"],r["end"]) for r in json.loads(registry)["windows"]]
    del registry
    node = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(node)==TARGET,"node #115")
    elf = ELFFile(BytesIO(node))
    text = elf.get_section_by_name(".text")
    code,bias = text.data(),text["sh_addr"]
    frames = {r["start"]:r for r in eh_frame_records(node)[1]}
    def read(v,n):
        require(bias<=v and v+n<=bias+len(code),"text bounds")
        return code[v-bias:v-bias+n]
    refs,proof = tables(elf,frames,methods,read)
    archive = bytearray()
    records = []
    for v,observations in sorted(refs.items()):
        depth, = {d for d,s in observations}
        raw = methods[depth]
        f = frames[v]
        require(f["end"]==v+len(raw) and f["lsda"] is None and v%16==0 and
                all(end<=v or start>=f["end"] for start,end in occupied),"unregistered complete FDE")
        native = read(v,len(raw))
        require(raw==native and read(f["end"],6)==b"\xcc"*6,"unmasked byte and padding check")
        controls = {d:sum(a!=b for a,b in zip(native,methods[d])) for d in range(1,5) if d!=depth}
        shifted = sum(a!=b for a,b in zip(raw,read(v+1,len(raw))))
        require(all(controls.values()) and shifted,"other depths and VA shift reject")
        records.append(dict(id=f"node115-revm-dup-{v:x}",va=v,length=len(raw),offset=len(archive),fde=f["fde"],
                            dependency="vendored-crates",crate="revm-interpreter",symbol=symbols[depth]["symbol"],
                            slots=[s for d,s in observations],opcode=0x7f+depth,depth=depth,
                            fields=[],control_mismatches=shifted,other_depth_mismatches=controls,
                            linked_sha256=digest(raw),unlinked_sha256=digest(raw),
                            target_body_sha256=digest(native),after_raw_equal_bytes=len(raw)))
        archive.extend(raw)
    for depth in range(1,5):
        found = set()
        i = -1
        while (i:=code.find(methods[depth],i+1))>=0:
            found.add(bias+i)
        require(len(found)==3 and found=={r["va"] for r in records if r["depth"]==depth},"full text hits")
    result = dict(target_sha256=TARGET,baseline_sha256=REGISTRY,census=CENSUS,inputs=INPUTS,
                  source_methods=symbols,dispatch=proof,records=records)
    return {"linked-code.bin":bytes(archive),
            "linked-comparison.json":(json.dumps(result,indent=2,sort_keys=True)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("deps",type=Path)
    parser.add_argument("harness",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
