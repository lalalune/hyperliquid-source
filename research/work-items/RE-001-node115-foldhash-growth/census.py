"""#3929, static node 115 foldhash table growth."""
import argparse
import csv
import importlib.util
import json
from pathlib import Path
import struct
import os
import subprocess
import sys

import capstone

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = "research/work-items/" + HERE.name
ITEMS = ROOT / "research/work-items"
WINDOW_PREFIX = "node115-foldhash-growth-"
spec = importlib.util.spec_from_file_location(
    "reader", ITEMS / "RE-002-node115-json-l1map-pair-seq/compare.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
sha, require = reader.digest, reader.require
from byte_progress import compare
import unwind_compare_115 as unwind



def frame(data, name, target):
    obj = unwind.Object(data)
    f, = [obj.frame(sc, off) for names,sc,off,_ in obj.functions() if name in names]
    require(unwind.cause(f, target) == "equal" and target["lsda"] is None, "unwind")
    require(unwind.cause(dict(f, range=f["range"]-1), target) == "range", "range control")
    return dict(cfa=f["cfa"].hex(), cie=f["cie"].hex())


def fields(rels):
    return [dict(offset=q, width=4, kind=k, addend=a) for q,k,a,_ in rels]


TARGETS = {
    0x4efb820: (0x64e6df0, [(0x2995350,0x2995695),(0x2a098b0,0x2a0a09f),(0x2a098b0,0x2a0aa86)]),
    0x4efd680: (0x64e7040, [(0x2a330e0,0x2a3330c)]),
}
CAPACITY = 0x4ef94a0
SEED = 0x64dfa78
MASK = 0x454f80
MESSAGE = 0x49bd80
LOCATION = 0x641cc98
GOT = {
    SEED: ("GLOBAL_SEED_STORAGE", (8,0,0x64ffe90)),
    0x64df568: ("memmove", (6,8,0)),
    0x64df4a0: ("_rjem_je_sdallocx", (8,0,104193584)),
    0x64df6b8: ("panic_fmt", (8,0,23596672)),
    0x64df480: ("_rjem_je_malloc", (8,0,104159280)),
    0x64df590: ("_rjem_je_mallocx", (8,0,104167408)),
    0x64df750: ("memset", (6,10,0)),
    0x64df490: ("handle_alloc_error", (8,0,21094993)),
}
GROW = [CAPACITY,SEED,MASK,MASK,0x64df568,SEED,0x64df4a0,MESSAGE,LOCATION,0x64df6b8]
ALLOC = [0x64df480,0x64df590,0x64df750,MESSAGE,LOCATION,0x64df6b8,0x64df490]


def build(root):
    require(not root.exists(), "fresh build directory")
    subprocess.run(["cargo","+1.95.0","rustc","--release","--locked","--offline",
                    "--manifest-path",str(HERE/"probe/Cargo.toml"),"-j","4","--",
                    "-Ccodegen-units=16","-Cllvm-args=-inlinehint-threshold=280"],
                   env=dict(os.environ,CARGO_TARGET_DIR=str(root.resolve()),RUSTFLAGS="-C save-temps"),
                   check=True)


def incoming(t,va):
    slot,sites = TARGETS[va]
    require(t.rela[slot]==(8,0,va), "caller RELATIVE")
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    refs = []
    for start,site in sites:
        raw = t.read(start,t.fde[start]-start)
        ins = {v:(n,m) for v,n,m,_ in md.disasm_lite(raw,start)}
        require(sum(n for n,_ in ins.values())==len(raw) and ins[site]==(6,"call"), "call boundary")
        b = t.read(site,6)
        require(b[:2]==b"\xff\x15" and site+6+struct.unpack_from("<i",b,2)[0]==slot,"slot")
        refs.append(dict(start=hex(start),end=hex(t.fde[start]),site=hex(site),
                         context=t.read(site-32,38).hex(),slot=hex(slot),callee=hex(va)))
    return refs


def check(path):
    t = reader.Target()
    frames = unwind.Image(t.b,unwind.TARGET_NAMES)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(row[0],16):row for row in csv.reader(f,delimiter="\t") if row[0].startswith("0x")}
    objs = [reader.Object(f.read_bytes()) for f in sorted((path/"release/deps").glob("*.rcgu.o"))
            if f.read_bytes()[:4]==b"\x7fELF"]
    funcs = [(o,n,b,rs) for o in objs for n,b,rs in o.functions() if "hashbrown" in n]
    grow, = [x for x in funcs if "reserve_rehash" in x[1] and len(x[2])==1430]
    alloc, = [x for x in funcs if "fallible_with_capacity" in x[1] and len(x[2])==428]

    def record(va,fn,dests):
        obj,sym,code,ops = fn
        require(t.fde[va]==va+len(code),"extent")
        target = t.read(va,len(code))
        masks = fields(ops)
        masked = set()
        links = []
        for (q,k,a,s),dest in zip(ops,dests,strict=True):
            require(a==-4 and code[q:q+4]==bytes(4),"addend")
            masked.update(range(q,q+4))
            def resolve(buf):
                return va+q+4+struct.unpack_from("<i",buf,q)[0]
            require(resolve(target)==dest,"destination")
            bad = bytearray(target)
            bad[q] ^= 1
            require(compare(code,bad,masks)["relocation_qualified"] and resolve(bad)!=dest,"operand control")
            item = dict(dest=hex(dest),symbol=s,operand=target[q:q+4].hex())
            if dest==CAPACITY:
                require(k==4 and s==alloc[1] and code[q-1]==0xe8,"constructor")
            elif dest in GOT:
                fragment,entry = GOT[dest]
                require(k==9 and fragment in s and t.rela[dest]==entry,"GOT")
                if entry[0]==6:
                    require(t.dyn(entry[1])==fragment,"import")
                elif dest!=SEED:
                    require(entry[2] in t.fde,"GOT code")
                item.update(slot=entry)
            elif dest==LOCATION:
                loc = ["/rust/deps/hashbrown-0.16.1/src/raw/mod.rs",37,40]
                require(k==2 and t.location(dest)==loc and any(o.location(s)==loc for o in objs),"panic Location")
                item.update(location=loc)
            else:
                val = {MASK:bytes([128])*16,MESSAGE:b"Hash table capacity overflow"}[dest]
                sources = [obj] if dest==MASK else objs
                vals = {o.b[o.sh[sc][4]+v:o.sh[sc][4]+v+len(val)] for o in sources
                        for n,_,sc,v,_ in o.syms if n==s and 0<sc<len(o.sh)}
                require(k==2 and vals=={val} and t.read(dest,len(val))==val,"literal")
                item.update(literal_hex=val.hex())
            links.append(item)
        require(len(masked)==4*len(ops),"overlap")
        for i in range(len(code)):
            if i not in masked:
                bad = bytearray(target)
                bad[i] ^= 1
                require(not compare(code,bad,masks)["relocation_qualified"],"stable control")
        result = compare(code,target,masks)
        require(result["relocation_qualified"],"comparison")
        return dict(start=va,end=t.fde[va],symbol=sym,source_body_sha256=sha(code),
                    target_body_sha256=sha(target),target_hex=target.hex(),relocations=masks,
                    comparison=result,bindings=links,frame=frame(obj.b,sym,frames.frame(va)))

    helper = record(CAPACITY,alloc,ALLOC)
    helper.update(source_hex=alloc[2].hex())
    records = []
    for va in TARGETS:
        row = ledger[va]
        require(row[1:4]==[hex(t.fde[va]),"1430",""] and not row[-1],"residual")
        records.append(dict(record(va,grow,GROW),source_offset=0,refs=incoming(t,va)))
    return grow[2],dict(work_item="RE-001",target_sha256=reader.SHA,records=records,helper=helper)


def build_delta(records,bodies_sha,census_sha):
    ev,src = REL+"/census.json",REL+"/bodies.bin"
    windows = []
    for i,r in enumerate(records):
        va,end = r["start"],r["end"]
        if end <= va:
            raise ValueError("empty window")
        windows.append(dict(id=WINDOW_PREFIX+format(va,"x"),target="node115",
            component="foundation",dependency="rust-std",start=va,end=end,
            label=f"sysroot hashbrown reserve_rehash, foldhash, 64-byte buckets ({va:#x})",
            source_kind="Rust 1.95.0 ThinLTO std HashMap model, shared body",
            boundary_basis="Complete .text FDE with decoded indirect callers, RELATIVE slot and matched CFA",
            target_body_sha256=r["target_body_sha256"],evidence=ev,
            source=dict(path=src,encoding="binary",offset=0,length=end-va,body_sha256=r["source_body_sha256"]),
            relocations=dict(path=ev,pointer=["records",i,"relocations"])))
    return dict(windows=windows,evidence_sha256={ev:census_sha,src:bodies_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("build_root", type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.build:
        for sub in ("16","second"):
            build(args.build_root/sub)
    code, doc = check(args.build_root/"16")
    require((code,doc)==check(args.build_root/"second"),"repeat")
    for name,data in [("bodies.bin",code),("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        path = HERE/name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes()==data,name)
        print(sha(data),name)
    for r in doc["records"]:
        print(hex(r["start"]),r["comparison"]["raw_equal_bytes"],r["comparison"]["equal_non_relocation_bytes"])
