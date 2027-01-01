"""#3929, static node 115 response data field MessagePack serialization."""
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
WINDOW_PREFIX = "node115-success-data-fields-"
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
    for obj in sorted((path / "release/deps").glob("success_fields-*.rcgu.o")):
        if not (".success_fields." in obj.name or ".impl_serde-" in obj.name):
            continue
        data = obj.read_bytes()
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


PARENT = 0x4d8ead0
STRINGS, NUMBERS = 0x527ab30, 0x52abd30
RESERVE, TEXT, UINT, HEX, SLOT = 0x5963a10, 0x57cf5d0, 0x57cfd20, 0x2eabb50, 0x64e4d08
TARGETS = {
    0x4e0e2d0: ("setGlobal", 0x4d8ee77, 0x4d8ee9d, STRINGS),
    0x4e0eeb0: ("liquidation", 0x4d8f09f, 0x4d8f0c8, NUMBERS),
    0x4e0f970: ("createVault", 0x4d8efd5, 0x4d8effe, HEX),
    0x4e0fa80: ("createSubAccount", 0x4d8f168, 0x4d8f186, HEX),
}
ROLES = {STRINGS:"11collect_seq", NUMBERS:"11collect_seq", HEX:"10to_hex_raw",
         RESERVE:"21do_reserve_and_handle", TEXT:"9write_str", UINT:"10write_uint"}


def calls(t, start):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    return {a:int(arg,16) for a,n,op,arg in md.disasm_lite(t.read(start,t.fde[start]-start),start)
            if op=="call" and n==5 and arg.startswith("0x")}


def caller(t, start):
    label, block, site, _ = TARGETS[start]
    raw = t.read(block,site+5-block)
    require(calls(t,PARENT).get(site)==start and raw[-11:-5]==bytes.fromhex("4c89f64c89fa"), "arguments")
    if label=="createSubAccount":
        addr = block+7+struct.unpack_from("<i",raw,3)[0]
        require(raw[:3]==bytes.fromhex("0f1005") and addr==0x450960,"tag pointer")
        key = t.read(addr,16)
    elif label=="setGlobal":
        key = raw[2:10]+raw[18:19]
    else:
        key = raw[2:9]+raw[18:22]
    require(key==label.encode(), "variant")
    return dict(tag=label, block=hex(block), call=hex(site), bytes=raw.hex())


def check(path):
    t = reader.Target()
    image = unwind.Image(t.b,unwind.TARGET_NAMES)
    with (ITEMS / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r[0],16): r for r in csv.reader(f,delimiter="\t") if r[0].startswith("0x")}
    funcs = list(objects(path))
    rows = [f for f in funcs if "success_fields4data17h" in f[0]]
    require(len(rows)==3,"data specializations")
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
        if dest in (STRINGS,NUMBERS):
            child = TEXT if dest==STRINGS else UINT
            edges = [hex(a) for a,d in calls(t,dest).items() if d==child]
            elements = [s for _,_,_,s in ops if ROLES[child] in s]
            require(len(edges)==len(elements)==4 and len(set(elements))==1,"sequence elements")
            detail["element_calls"] = edges
            helper(elements[0],child)

    def role(fn):
        sym = fn[2][0][3]
        if ROLES[HEX] in sym:
            return HEX
        (ops,) = [f[2] for f in funcs if f[0]==sym]
        (kind,) = [k for k in (TEXT,UINT) if any(ROLES[k] in s for _,_,_,s in ops)]
        return STRINGS if kind==TEXT else NUMBERS

    for start,(_,_,_,kind) in TARGETS.items():
        end = t.fde[start]
        row = ledger[start]
        require(row[1:4]==[hex(end),str(end-start),""] and not row[-1],"ledger")
        (fn,) = [f for f in rows if role(f)==kind]
        name,code,ops,data = fn
        require(len(code)==end-start,"extent")
        target = t.read(start,len(code))
        masks = fields(ops)
        stats = compare(code,target,masks)
        require(stats["relocation_qualified"],"stable bytes")
        dests = ([SLOT,TEXT] if kind==HEX else [kind,kind])+[RESERVE]*2
        links = []
        for (q,k,a,sym),dest in zip(ops,dests,strict=True):
            def resolve(b):
                return start+q+4+struct.unpack_from("<i",b,q)[0]
            require(a==-4 and resolve(target)==dest,"destination")
            if dest==SLOT:
                require(k==9 and target[q-2:q]==b"\xff\x15" and t.rela[dest]==(8,0,HEX),"GOT")
            else:
                opcode = b"\x0f\x85" if q==6 else b"\xe9" if q==74 else b"\xe8"
                require(k==4 and target[q-len(opcode):q]==opcode,"PLT32")
            helper(sym,HEX if dest==SLOT else dest)
            bad = bytearray(target)
            bad[q] ^= 1
            require(compare(code,bad,masks)["relocation_qualified"] and resolve(bad)!=dest,"field control")
            links.append(dict(destination=hex(dest),operand=target[q:q+4].hex(),symbol=sym))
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
    left,right = records[:2]
    require(left["symbol"]!=right["symbol"] and left["bindings"][0]["symbol"]!=right["bindings"][0]["symbol"]
            and left["source_body_sha256"]==right["source_body_sha256"],"sequence swap control")
    require(records[2]["source_offset"]==records[3]["source_offset"] and
            [b["destination"] for b in records[2]["bindings"]]==[b["destination"] for b in records[3]["bindings"]],
            "address twin")
    return bodies, dict(work_item="RE-001",target_sha256=reader.SHA,records=records,helpers=helpers)


def build_delta(records,bodies_sha,census_sha):
    ev, src = REL + "/census.json", REL + "/bodies.bin"
    windows = []
    for i,r in enumerate(records):
        va,end = r["start"],r["end"]
        if r["source_offset"] < 0: raise ValueError("negative source offset")
        windows.append(dict(id=WINDOW_PREFIX+format(va,"x"),target="node115",
            component="action-dispatch",dependency="vendored-crates",
            start=va,end=end,label=f"rmp-serde SerializeStruct data field for {TARGETS[va][0]} ({hex(va)})",
            source_kind="Rust 1.95.0 ThinLTO rmp-serde 1.3.0 specialized by value",
            boundary_basis="Complete .text FDE with success enum call, field key and equal unwind",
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
