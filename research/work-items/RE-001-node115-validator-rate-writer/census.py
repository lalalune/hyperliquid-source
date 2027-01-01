"""#3929, static node 115 ABCI validator rate serialization."""
import argparse
import csv
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = "research/work-items/" + HERE.name
ITEMS = ROOT / "research/work-items"
WINDOW_PREFIX = "node115-validator-rate-writer-"
spec = importlib.util.spec_from_file_location(
    "reader", ITEMS / "RE-002-node115-json-l1map-pair-seq/compare.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
sha, require = reader.digest, reader.require
from byte_progress import compare
import unwind_compare_115 as unwind



def build(path, units):
    import os
    require(not path.exists(), "use a fresh target directory")
    env = dict(os.environ, CARGO_TARGET_DIR=str(path.resolve()), RUSTFLAGS="-Csave-temps")
    subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "-j2", "--release",
                    "--manifest-path", str(HERE / "probe/Cargo.toml"), "--", f"-Ccodegen-units={units}", "-Cllvm-args=-inline-threshold=450"],
                   env=env, check=True)


def objects(path):
    for obj in sorted((path / "release/deps").glob("rate_fields-*.rcgu.o")):
        data = obj.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        for sym, code, rels in reader.Object(data).functions():
            yield sym, code, rels, data


def frame(data, name, target):
    obj = unwind.Object(data)
    f, = [obj.frame(sc, off) for names,sc,off,_ in obj.functions() if name in names]
    require(unwind.cause(f, target) == "equal" and target["lsda"] is None, "unwind")
    require(unwind.cause(dict(f, range=f["range"]-1), target) == "range", "range control")
    return dict(cfa=f["cfa"].hex(), cie=f["cie"].hex())


def fields(rels):
    return [dict(offset=q, width=4, kind=k, addend=a) for q,k,a,_ in rels]


RESERVE = 0x5963a10
ROLES = {RESERVE:"21do_reserve_and_handle",0x510d230:"13serialize_key",
         0x5a03950:"rate_fields..Median$GT$9serialize"}
KEYS = {0x916b92:"risk_free_rate"}
MEMCPY = 0x64df508
PANIC = {0x64df730:("5panic",0x1680e60), 0x64df520:("panic_const_add_overflow",0x1681da0),
         0x64df848:("panic_const_sub_overflow",0x1681e40)}
LOC = {0x64a1eb8:[664,42],0x649cec8:[2022,9],0x649ceb0:[2032,9]}
COLD = [0x91c251,0x64a1eb8,0x64df730]
OVERFLOW = [0x649cec8,0x64df520,0x649ceb0,0x64df848]
START = 0x4d7d650
DESTS = [0x916b92,0x510d230,0x5a03950,MEMCPY,RESERVE,RESERVE]+COLD+[RESERVE]*3+OVERFLOW


def caller(t,start):
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    rows = []
    for parent,site,callee in [(0x55fc350,0x55fcb83,0x5671390),
                               (0x55fcdf0,0x55fd623,0x5671390),
                               (0x5671390,0x56713ea,start)]:
        ins = {i.address:i for i in md.disasm(t.read(parent,t.fde[parent]-parent),parent)}
        require(ins[site].mnemonic=="call" and ins[site].op_str==hex(callee),"direct caller")
        if callee==start:
            i = ins[0x56713a4]
            require(i.mnemonic=="lea" and i.address+i.size+i.disp==0x929910,"stream key LEA")
            require(t.read(0x929910,27)==b"validator_l1_stream_tracker","stream key")
        block = min(pc for pc in ins if pc>=site-90)
        rows.append(dict(parent=hex(parent),site=hex(site),destination=hex(callee),
                         block=hex(block),raw=t.read(block,site+5-block).hex()))
    return rows


def literal(data,sym,expected):
    obj = reader.Object(data)
    (_,_,sec,pos,size), = [s for s in obj.syms if s[0]==sym and s[2]]
    require((size or obj.sh[sec][5])==len(expected),"literal length")
    off = obj.sh[sec][4]+pos
    require(obj.b[off:off+len(expected)]==expected,"literal bytes")


def check(path):
    t = reader.Target()
    image = unwind.Image(t.b,unwind.TARGET_NAMES)
    with (ITEMS / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r[0],16): r for r in csv.reader(f,delimiter="\t") if r[0].startswith("0x")}
    funcs = list(objects(path))
    helpers, bindings = {}, {}
    def definition(sym):
        for obj in sorted((path/"release/deps").glob("rate_fields-*.rcgu.o")):
            data = obj.read_bytes()
            if data.startswith(b"\x7fELF") and sym.encode() + b"\0" in data:
                if any(n==sym and shn for n,_,shn,_,_ in reader.Object(data).syms):
                    return data
        raise ValueError(sym)
    records = []

    def helper(sym,dest):
        require(ROLES[dest] in sym and bindings.setdefault(sym,dest)==dest,"helper role")
        if hex(dest) in helpers:
            require(helpers[hex(dest)]["symbol"]==sym,"one symbol per helper")
            return
        (_,code,ops,_), = [f for f in funcs if f[0]==sym]
        raw = t.read(dest,t.fde[dest]-dest)
        detail = dict(source_hex=code.hex(),target_sha256=sha(raw),symbol=sym,
                      target_length=len(raw),source_length=len(code),relocations=fields(ops))
        if len(raw)==len(code):
            detail["comparison"] = compare(code,raw,detail["relocations"])
        helpers[hex(dest)] = detail

    start,role,dests = START,"Rate",DESTS
    end = t.fde[start]
    row = ledger[start]
    require(row[1:4]==[hex(end),str(end-start),""] and not row[-1],"ledger")
    (fn,) = [f for f in funcs if "rate_fields.."+role+"$GT$9serialize17h" in f[0] and len(f[1])==end-start]
    name,code,ops,data = fn
    require(len(code)==end-start,"extent")
    target = t.read(start,len(code))
    masks = fields(ops)
    stats = compare(code,target,masks)
    require(stats["relocation_qualified"],"stable bytes")
    links = []
    for (q,k,a,sym),dest in zip(ops,dests,strict=True):
        def resolve(b):
            return start+q+4+struct.unpack_from("<i",b,q)[0]
        require(a==-4 and resolve(target)==dest,"destination")
        extra = {}
        if dest in LOC:
            loc = reader.Object(definition(sym)).location(sym)
            actual = t.location(dest)
            require(k==2 and loc[1:]==actual[1:]==LOC[dest],"panic line and column")
            require(loc[0].endswith("serde_json-1.0.154/src/ser.rs") and
                    actual[0].endswith("serde_json/src/ser.rs"),"panic file")
            extra["location"] = ["serde_json/src/ser.rs",*loc[1:]]
        elif dest==0x91c251:
            require(k==2,"panic message")
            literal(definition(sym),sym,t.read(dest,40))
        elif dest==MEMCPY:
            kind,idx,_ = t.rela[dest]
            require(k==9 and sym==t.dyn(idx)=="memcpy" and kind==6,"memcpy slot")
        elif dest in PANIC:
            tag,callee = PANIC[dest]
            require(k==9 and tag in sym and t.rela[dest]==(8,0,callee),"panic slot")
            extra["callee"] = hex(callee)
        elif dest in KEYS:
            key = KEYS[dest].encode()
            require(k==2 and t.read(dest,len(key))==key,"key")
            literal(data,sym,key)
        else:
            require(k==4 and target[q-1]==0xe8,"PLT32")
            helper(sym,dest)
        bad = bytearray(target)
        bad[q] ^= 1
        require(compare(code,bad,masks)["relocation_qualified"] and resolve(bad)!=dest,"field control")
        links.append(dict(destination=hex(dest),operand=target[q:q+4].hex(),symbol=sym,literal=KEYS.get(dest),**extra))
    masked = {q+i for q,_,_,_ in ops for i in range(4)}
    for q in range(len(code)):
        if q not in masked:
            bad = bytearray(target)
            bad[q] ^= 1
            require(not compare(code,bad,masks)["relocation_qualified"],"stable byte control")
    require(len(bindings)==3,"distinct helpers")
    # Reject the other 607-byte writer even if all 16 displacements are masked.
    other = t.read(0x4d7dbd0,len(code))
    negative = compare(code,other,masks)
    require(not negative["relocation_qualified"],"different writer")
    require([i for i in range(len(code)) if i not in masked and code[i]!=other[i]]
            ==[95,160,162,163,165],"key length and argument registers")
    for (q,_,_,_),dest in zip(ops[:3],dests[:3]):
        other_dest = 0x4d7dbd0+q+4+struct.unpack_from("<i",other,q)[0]
        if dest!=0x510d230:
            require(other_dest!=dest,"reject other key and payload")
    records.append(dict(start=start,end=end,symbol=name,source_offset=0,
                        source_body_sha256=sha(code),target_body_sha256=sha(target),
                        caller=caller(t,start),target_hex=target.hex(),relocations=masks,
                        comparison=stats,bindings=links,frame=frame(data,name,image.frame(start))))
    return code, dict(work_item="RE-001",target_sha256=reader.SHA,records=records,helpers=helpers,
                      negative={"start":"0x4d7dbd0","comparison":negative})


def build_delta(records,bodies_sha,census_sha):
    ev, src = REL + "/census.json", REL + "/bodies.bin"
    windows = []
    seen = set()
    for i,r in enumerate(records):
        va,end = r["start"],r["end"]
        if va in seen: raise ValueError("duplicate start")
        seen.add(va)
        windows.append(dict(id=WINDOW_PREFIX+format(va,"x"),target="node115",
            component="abci",
            start=va,end=end,label=f"ABCI validator_l1_stream_tracker risk_free_rate, pretty JSON ({hex(va)})",
            source_kind="Rust 1.95.0 ThinLTO serde derive borrowed pretty JSON writer",
            boundary_basis="Complete .text FDE with caller edges, checked literals and equal unwind",
            target_body_sha256=r["target_body_sha256"],evidence=ev,
            source=dict(path=src,encoding="binary",offset=r["source_offset"],length=end-va,
                        body_sha256=r["source_body_sha256"]),
            relocations=dict(path=ev,pointer=["records",i,"relocations"])))
    return dict(windows=windows,evidence_sha256={ev:census_sha,src:bodies_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("build_root", type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    root = args.build_root
    if args.build:
        for label, units in (("a",16), ("b",16)):
            build(root/label, units)
    code, doc = check(root/"a")
    require((code, doc) == check(root/"b"), "repeat comparison")
    for name, data in [("bodies.bin",code),("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(sha(data), name)
    for r in doc["records"]: print(hex(r["start"]), r["comparison"]["raw_equal_bytes"],r["comparison"]["equal_non_relocation_bytes"])
