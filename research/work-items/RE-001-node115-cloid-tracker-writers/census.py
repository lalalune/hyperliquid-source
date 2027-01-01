"""#3929, static node 115 orderbook tracker MessagePack and JSON serialization."""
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
WINDOW_PREFIX = "node115-cloid-tracker-writers-"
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
    for obj in sorted((path / "release/deps").glob("track_fields-*.rcgu.o")):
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
    rows = [dict(offset=q, width=4, kind=k, addend=a) for q,k,a,_ in rels]
    if len({r['offset'] for r in rows}) != len(rows):
        raise ValueError('duplicate relocation offset')
    return rows


MAP, ARRAY, TEXT, RESERVE = 0x57ce100, 0x57ceba0, 0x57cf860, 0x5963a10
ROLES = {MAP:"13write_map_len", ARRAY:"15write_array_len", TEXT:"9write_str",
         RESERVE:"21do_reserve_and_handle"}
for collect in (0x52d8470,0x529fc80,0x52d36a0,0x52ba3e0,0x52dea10,0x52ec2a0):
    ROLES[collect] = "11collect_seq"
KEYS = {0x916bb5:"user_trackers",0x9160e1:"o",0x9166b7:"c"}
PRETTY = {0x4d7dbd0,0x4d7df60}
ROLES.update({0x510d230:"13serialize_key",0x5033800:"11collect_seq",
              0x5042110:"11collect_seq",0x503a750:"11collect_seq"})
MEMCPY = 0x64df508
PANIC = {0x64df730:("5panic",0x1680e60), 0x64df520:("panic_const_add_overflow",0x1681da0),
         0x64df848:("panic_const_sub_overflow",0x1681e40)}
LOC = {0x64a1eb8:[664,42],0x649cec8:[2022,9],0x649ceb0:[2032,9]}
COLD = [0x91c251,0x64a1eb8,0x64df730]
OVERFLOW = [0x649cec8,0x64df520,0x649ceb0,0x64df848]
TARGETS = {
    0x4d7d990: ("Trackers","orderbook",[(0x5913e10,0x5913f3a),(0x5914e80,0x5914faa)],
                [MAP,ARRAY,0x916bb5,TEXT,0x52d8470]),
    0x4d7da70: ("Trackers","orderbook",[(0x5914390,0x5914512),(0x5914a90,0x5914c12)],
                [0x529fc80]+[RESERVE]*3),
    0x4d7dbd0: ("Trackers","orderbook",[(0x5914090,0x59141c7),(0x5914780,0x59148b7)],
                [0x916bb5,0x510d230,0x5033800,MEMCPY,RESERVE,RESERVE]+COLD+[RESERVE]*3+OVERFLOW),
    0x4d7df60: ("Tracker","orderbook",[(0x5033800,0x5033aed)],
                [0x9160e1,0x510d230,0x5042110,0x9166b7,0x510d230,0x503a750,MEMCPY,RESERVE]
                +COLD+[RESERVE]*5+OVERFLOW),
    0x4d7de30: ("Tracker","orderbook",[(0x52d8470,0x52d873a)],
                [MAP,ARRAY,0x9160e1,TEXT,0x52d36a0,0x9166b7,TEXT,0x52ba3e0]),
    0x4d7e250: ("Tracker","orderbook",[(0x5319f70,0x531a0a8)],
                [0x52dea10,0x52ec2a0]+[RESERVE]*5),
}


def caller(t,start):
    records = []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    for parent,site in TARGETS[start][2]:
        ins = {i.address:i for i in md.disasm(t.read(parent,t.fde[parent]-parent),parent)}
        require(ins[site].mnemonic=="call" and ins[site].op_str==hex(start),"direct caller")
        row = dict(parent=hex(parent),site=hex(site))
        if start==0x4d7d990:
            i = ins[site-40]
            va = i.address+i.size+i.disp
            require(i.mnemonic=="lea" and "rip" in i.op_str and va==0x937c56,"Book key")
            require(t.read(va,13)==b"cloid_tracker" and ins[site-10].op_str=="rsi, [r15 + 0x38]","field")
        if start==0x4d7da70:
            require(t.read(site-26,5)+t.read(site-41,8)==b"cloid_tracker","inline key")
        if start==0x4d7dbd0:
            i = ins[site-83]
            require(i.mnemonic=="lea" and i.address+i.size+i.disp==0x937c56,"pretty key")
            require(ins[site-53].op_str=="rdi, [rbx + 0x38]","pretty field")
        block = min(pc for pc in ins if pc>=site-88)
        row.update(block=hex(block),raw=t.read(block,site+5-block).hex())
        records.append(row)
    return records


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
    helpers, bindings, offsets = {}, {}, {}
    def definition(sym):
        for obj in sorted((path/"release/deps").glob("track_fields-*.rcgu.o")):
            data = obj.read_bytes()
            if data.startswith(b"\x7fELF") and sym.encode() + b"\0" in data:
                if any(n==sym and shn for n,_,shn,_,_ in reader.Object(data).syms):
                    return data
        raise ValueError(sym)
    bodies, records = b"", []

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

    for start,(role,component,sites,dests) in TARGETS.items():
        end = t.fde[start]
        row = ledger[start]
        require(row[1:4]==[hex(end),str(end-start),""] and not row[-1],"ledger")
        (fn,) = [f for f in funcs if "track_fields.."+role+"$GT$9serialize17h" in f[0] and len(f[1])==end-start]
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
        if name not in offsets:
            offsets[name] = len(bodies)
            bodies += code
        records.append(dict(start=start,end=end,symbol=name,source_offset=offsets[name],
                            source_body_sha256=sha(code),target_body_sha256=sha(target),
                            caller=caller(t,start),target_hex=target.hex(),relocations=masks,
                            comparison=stats,bindings=links,frame=frame(data,name,image.frame(start))))
    require(len(offsets)==6 and len(bindings)==14,"distinct writers and helpers")
    for parent,sites in [(0x52d8470,[0x52d85de]),(0x529fc80,[0x529fd90,0x529fe5b,0x529fe8b])]:
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        ins = {i.address:i for i in md.disasm(t.read(parent,t.fde[parent]-parent),parent)}
        for site in sites:
            require(ins[site].mnemonic=="call" and ins[site].op_str=="0x5319f70","pair path")
        helpers[hex(parent)]["pair_calls"] = [hex(x) for x in sites]
    return bodies, dict(work_item="RE-001",target_sha256=reader.SHA,records=records,helpers=helpers)


def build_delta(records,bodies_sha,census_sha):
    ev, src = REL + "/census.json", REL + "/bodies.bin"
    windows = []
    for i,r in enumerate(records):
        va,end = r["start"],r["end"]
        writer = "owned" if va in (0x4d7da70,0x4d7e250) else "borrowed"
        fmt = "pretty JSON" if va in PRETTY else "MessagePack"
        windows.append(dict(id=WINDOW_PREFIX+format(va,"x"),target="node115",
            component=TARGETS[va][1],
            start=va,end=end,label=f"Book cloid_tracker {TARGETS[va][0]}::serialize, {writer} {fmt} ({hex(va)})",
            source_kind=f"Rust 1.95.0 ThinLTO serde derive {writer} {fmt} writer",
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
