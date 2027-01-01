"""#3929, static node 115 state and reply field MessagePack serialization."""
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
WINDOW_PREFIX = "node115-state-reply-fields-"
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
                    "--manifest-path", str(HERE / "probe/Cargo.toml"), "--", f"-Ccodegen-units={units}"],
                   env=env, check=True)


def objects(path):
    for obj in sorted((path / "release/deps").glob("borrow_fields-*.rcgu.o")):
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


MAP, ARRAY, TEXT, UINT = 0x57ce100, 0x57ceba0, 0x57cf860, 0x57d00b0
HEX, SLOT, CLOCK, ID = 0x2eabb50, 0x64e4d08, 0x5307510, 0x4e0d7a0
ROLES = {0x5184a30:"Bucket$GT$9serialize", MAP:"13write_map_len", ARRAY:"15write_array_len", TEXT:"9write_str",
         UINT:"10write_uint", HEX:"10to_hex_raw", CLOCK:"11collect_str", ID:"7emit_id"}
RESERVE, BROADCAST = 0x5963a10, 0x5482ec0
ROLES.update({RESERVE:"21do_reserve_and_handle", BROADCAST:"borrow_fields..Origin",
              0x57cf5d0:"9write_str", 0x57cfd20:"10write_uint"})
KEYS = {0x916818:"t",0x9160e0:"s",0x9166b7:"c",0x9167a2:"u",0x9160e4:"l",
        0x459180:"hardfork",0x916940:"version",0x9160ff:"round",0x45a158:"data",
        0x916af1:"delayedUntil",0x916acc:"id",0x9160f9:"height",0x459c78:"tx_index",
        0x459ad0:"proposer"}
GROUP = [TEXT,MAP,ARRAY]
for key in (0x916818,0x9160e0,0x9166b7,0x9167a2,0x9160e4):
    GROUP.extend([key,TEXT,UINT])
# Each caller is a containing FDE and the VA of a direct call.
TARGETS = {
    0x4e0bb40: ("group","exchange",[(0x4d95850,a) for a in (0x4d95b6c,0x4d95ba3,0x4d95bdd)],GROUP),
    0x4e0bdb0: ("hardfork","abci",[(0x4d6d890,0x4d6daae),(0x4d93030,0x4d93101)],
                [0x459180,TEXT,MAP,ARRAY,0x916940,TEXT,UINT,0x9160ff,TEXT,UINT]),
    0x4e0c110: ("delayed","action-dispatch",[(0x4d8fcd0,0x4d905b7)],
                [0x45a158,TEXT,MAP,ARRAY,0x916af1,TEXT,UINT,ID]),
    ID: ("emit_id","action-dispatch",[(0x4e0c110,0x4e0c1f9),(0x4d75be0,0x4d75d1c)],
         [0x916acc,TEXT,MAP,ARRAY,0x9160f9,TEXT,UINT,0x459c78,TEXT,UINT]),
    0x4e0da40: ("clock","abci",[(0x4d93030,0x4d93250),(0x4d93030,0x4d93278)],[TEXT,CLOCK]),
    0x4e0dfc0: ("proposer","abci",[(0x4d6d890,0x4d6dac9)],[0x459ad0,TEXT,SLOT,TEXT]),
    0x4e0dbf0: ("bucket","exchange",[(0x4d95850,0x4d95c6b)],[TEXT,0x5184a30]),
    0x4e0bee0: ("proposal","action-dispatch",[(0x4d8ead0,0x4d8ed0f)],[SLOT,0x57cf5d0,RESERVE,RESERVE]),
    0x4e0c9c0: ("token","action-dispatch",[(0x4d8ead0,0x4d8f64b)],[0x57cfd20,RESERVE,RESERVE]),
    0x4e0db30: ("broadcaster","action-dispatch",[(0x4d75830,0x4d75a90)],[BROADCAST,RESERVE,RESERVE]),
}
CALLER_KEYS = {
    0x4d95c6b:(0x4d95c59,0x916818,"t"),
    0x4d95b6c:(0x4d95b5d,0x916816,"M"), 0x4d95ba3:(0x4d95b94,0x916817,"b"),
    0x4d95bdd:(0x4d95bce,0x9166b7,"c"), 0x4d905b7:(0x4d9058c,0x91713a,"delayed"),
    0x4d93250:(0x4d9323c,0x459e8c,"time"), 0x4d93278:(0x4d93264,0x916104,"prev_time"),
}


def caller(t,start):
    records = []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    for parent,site in TARGETS[start][2]:
        ins = {i.address:i for i in md.disasm(t.read(parent,t.fde[parent]-parent),parent)}
        require(ins[site].mnemonic=="call" and ins[site].op_str==hex(start),"direct caller")
        row = dict(parent=hex(parent),site=hex(site))
        if site in CALLER_KEYS:
            address,va,key = CALLER_KEYS[site]
            i = ins[address]
            require(i.mnemonic=="lea" and "rip" in i.op_str and address+i.size+i.disp==va,"LEA")
            require(t.read(va,len(key))==key.encode(),"caller tag")
            row.update(key=key,address=hex(va))
        if site==0x4d8ed0f:
            i = ins[0x4d8ecea]
            va = i.address+i.size+i.disp
            require(va==0x91711f and t.read(va,16)+t.read(0x4d8ecfa,2)==b"governanceProposal","proposal")
        if site==0x4d8f64b:
            require(t.read(0x4d8f633,4)+t.read(0x4d8f62f,1)==b"token","token")
        if site==0x4d75a90:
            require(ins[0x4d75a80].op_str=="r14, 0x125","payload")
            require(t.read(0x5482f1b,7)+t.read(0x5482f2b,4)==b"Broadcaster","origin tag")
            require(t.read(0x5482fa3,2)+t.read(0x5482f9e,1)==b"Evm","other tag")
        block = min(pc for pc in ins if pc>=site-48)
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
        (fn,) = [f for f in funcs if "borrow_fields"+str(len(role))+role+"17h" in f[0]]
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
            if dest in KEYS:
                key = KEYS[dest].encode()
                require(k==2 and t.read(dest,len(key))==key,"key")
                literal(data,sym,key)
            elif dest==SLOT:
                require(k==9 and target[q-2:q]==bytes.fromhex("ff15") and t.rela[dest]==(8,0,HEX),"GOT")
                helper(sym,HEX)
            else:
                require(k==4 and target[q-1]==(0xe9 if dest in (0x5184a30,BROADCAST) else 0xe8),"PLT32")
                helper(sym,dest)
            bad = bytearray(target)
            bad[q] ^= 1
            require(compare(code,bad,masks)["relocation_qualified"] and resolve(bad)!=dest,"field control")
            links.append(dict(destination=hex(dest),operand=target[q:q+4].hex(),symbol=sym,literal=KEYS.get(dest)))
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
    require(helpers[hex(ID)]["symbol"]==records[3]["symbol"],"delayed id identity")
    require(records[1]["symbol"]!=records[3]["symbol"] and
            records[1]["source_offset"]!=records[3]["source_offset"],"separate literals")
    return bodies, dict(work_item="RE-001",target_sha256=reader.SHA,records=records,helpers=helpers)


def build_delta(records,bodies_sha,census_sha):
    ev, src = REL + "/census.json", REL + "/bodies.bin"
    windows = []
    seen = set()
    for i,r in enumerate(records):
        va,end = r["start"],r["end"]
        if va in seen: raise ValueError("duplicate start")
        seen.add(va)
        writer = "owned" if RESERVE in TARGETS[va][3] else "borrowed"
        windows.append(dict(id=WINDOW_PREFIX+format(va,"x"),target="node115",
            component=TARGETS[va][1],dependency="vendored-crates",
            start=va,end=end,label=f"rmp-serde SerializeStruct {writer} field {TARGETS[va][0]} ({hex(va)})",
            source_kind=f"Rust 1.95.0 ThinLTO rmp-serde 1.3.0 {writer} writer",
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
