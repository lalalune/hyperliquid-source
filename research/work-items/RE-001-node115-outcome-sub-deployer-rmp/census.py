"""#3929, static node 115 SetSubDeployerInput MessagePack serialization."""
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
WINDOW_PREFIX = "node115-outcome-sub-deployer-rmp-"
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
    for obj in sorted((path / "release/deps").glob("sub_probe-*.sub_probe.*.rcgu.o")):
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
    rows = [dict(offset=q, width=4, kind=k, addend=a) for q,k,a,_ in rels]
    if any(r['offset'] < 0 for r in rows): raise ValueError('negative relocation offset')
    return rows


BORROWED, OWNED = 0x469d780, 0x469d9d0
MAP, ARRAY = 0x3d4f6d0, 0x3d50270
BSTR, OSTR = 0x41c6110, 0x41c6610
BENUM, OENUM = 0x3c0b9e0, 0x3c0bab0
MARKER, RESERVE, GROW = 0x3d52310, 0x43bd910, 0x43bd550
HEX = 0x64e4d08
ROLES = {MAP:"13write_map_len", ARRAY:"15write_array_len", BSTR:"3str9write_str",
         OSTR:"3str9write_str", BENUM:"SubDeployerVariant$GT$9serialize",
         OENUM:"SubDeployerVariant$GT$9serialize", MARKER:"6Marker5to_u8",
         GROW:"11finish_grow", RESERVE:"7reserve21do_reserve_and_handle",
         HEX:"impl_serde9serialize10to_hex_raw"}
KEYS = {0x7db359:"variant", 0x459fa4:"user", 0x7db360:"allowed",
        0x7bab00:"registerAndAssociateNamedOutcomeFromTemplate",
        0x7bab2c:"registerQuestionFromTemplate",
        0x7bab48:"registerStandaloneOutcomeFromTemplate",
        0x7bab6d:"settleOutcome", 0x7bab7a:"settleQuestion"}
DESTS = {
    BORROWED:[MAP,ARRAY,0x7db359,BSTR,BENUM,0x459fa4,BSTR,HEX,BSTR,0x7db360,BSTR,MARKER,GROW,RESERVE],
    OWNED:[OENUM,HEX,OSTR,MARKER]+[RESERVE]*8,
    BENUM:[0x7b375c,0x7bab00,BSTR,0x7bab7a,BSTR,0x7bab48,BSTR,0x7bab6d,BSTR,0x7bab2c,BSTR],
    OENUM:[0x7b3770,0x7bab00,OSTR,0x7bab48,OSTR,0x7bab38,0x7bab2c]+[RESERVE]*6,
}


def incoming(t):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    refs = {BORROWED:[], OWNED:[]}
    for parent, end, first, sites in [
        (0x419d8a0,0x419dc47,BORROWED,[0x419d98f,0x419d9c9,0x419dacd,0x419dafb]),
        (0x419cd20,0x419d0c7,OWNED,[0x419ce0f,0x419ce49,0x419cf4d,0x419cf7b])
    ]:
        require(t.fde[parent]==end, "caller FDE")
        calls = [(a,int(op,16)) for a,n,m,op in md.disasm_lite(t.read(parent,end-parent),parent)
                 if m=="call" and n==5 and op in (hex(BORROWED),hex(OWNED))]
        require(calls==list(zip(sites,[first,first,first,OWNED])), "writer selection")
        for site,dest in calls:
            refs[dest].append([hex(parent),hex(site),t.read(site,5).hex()])
    return refs


def data_binding(t, obj, symbol, name, start, dest, addend):
    (_,_,sec,pos,size), = [s for s in obj.syms if s[0]==symbol and s[2]]
    if dest in (0x7b375c,0x7b3770):
        require(symbol==".rodata."+name and obj.sh[sec][5]==20 and addend==-4,"switch")
        entries = []
        for i,(q,k,a,s) in enumerate(obj.rela[sec]):
            require((q,k,obj.syms[s][0])==(4*i,2,".text."+name),"jump table")
            offset = dest+struct.unpack("<i",t.read(dest+q,4))[0]-start
            require(offset==a-q and 0 <= offset < t.fde[start]-start,"jump")
            entries.append(offset)
        require(len(set(entries))==len(entries)==5,"variant count")
        return dict(offsets=entries)
    base = dest-addend-4
    label = KEYS[base].encode()
    require((size or obj.sh[sec][5])==len(label) and 0<=addend+4<len(label),"key size")
    off = obj.sh[sec][4]+pos
    require(obj.b[off:off+len(label)]==t.read(base,len(label))==label,"literal")
    return dict(literal=label.decode(),offset_in_literal=addend+4)


def check(path):
    t = reader.Target()
    image = unwind.Image(t.b,unwind.TARGET_NAMES)
    with (ITEMS / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r[0],16): r for r in csv.reader(f,delimiter="\t") if r[0].startswith("0x")}
    callers = incoming(t)
    funcs = list(objects(path))
    bodies, records, helpers = b"", [], {}
    bindings = {}

    def inspect(start, fn):
        name, code, ops, data = fn
        end = t.fde[start]
        require(end-start==len(code),"extent")
        target = t.read(start,len(code))
        masks = fields(ops)
        stats = compare(code,target,masks)
        require(stats["relocation_qualified"],"body")
        obj = reader.Object(data)
        links = []
        for (q,k,a,sym),dest in zip(ops,DESTS[start],strict=True):
            def resolve(b):
                return start+q+4+struct.unpack_from("<i",b,q)[0]
            require(resolve(target)==dest,"destination")
            bad = bytearray(target)
            bad[q] ^= 1
            require(compare(code,bad,masks)["relocation_qualified"] and resolve(bad)!=dest,"field control")
            item = dict(dest=hex(dest),operand=target[q:q+4].hex())
            if k==2:
                item.update(data_binding(t,obj,sym,name,start,dest,a))
            else:
                require(a==-4 and ROLES[dest] in sym,"role")
                item.update(symbol=sym.split("17h")[0])
                if dest==HEX:
                    require(k==9 and t.rela[dest]==(8,0,0x2eabb50) and 0x2eabb50 in t.fde,"GOT")
                    item.update(implementation="0x2eabb50")
                else:
                    require(k==4 and target[q-1]==232 and dest in t.fde,"PLT32")
                    require(bindings.setdefault(sym,dest)==dest,"inconsistent symbol")
                    if hex(dest) not in helpers:
                        child, = [f for f in funcs if f[0]==sym]
                        if dest in (BENUM,OENUM):
                            detail = inspect(dest,child)
                            detail["source_hex"] = child[1].hex()
                        else:
                            buf = child[1]
                            raw = t.read(dest,t.fde[dest]-dest)
                            detail = dict(source_hex=buf.hex(),target_sha256=sha(raw),
                                          target_length=len(raw),source_length=len(buf),
                                          relocations=fields(child[2]))
                            if len(buf)==len(raw):
                                detail["comparison"] = compare(buf,raw,detail["relocations"])
                        helpers[hex(dest)] = detail
            links.append(item)
        masked = {q+i for q,_,_,_ in ops for i in range(4)}
        for q in range(len(code)):
            if q in masked:
                continue
            bad = bytearray(target)
            bad[q] ^= 1
            require(not compare(code,bad,masks)["relocation_qualified"],"stable byte control")
        return dict(start=start,end=end,symbol=name.split("17h")[0],source_body_sha256=sha(code),
                    target_body_sha256=sha(target),target_hex=target.hex(),relocations=masks,
                    comparison=stats,bindings=links,frame=frame(data,name,image.frame(start)))

    rows = [f for f in funcs if "SetSubDeployerInput$GT$9serialize17h" in f[0]]
    require(len(rows)==2,"two writer instances")
    for start,end in [(BORROWED,0x469d9c2),(OWNED,0x469dce3)]:
        row = ledger[start]
        require(row[1:4]==[hex(end),str(end-start),""] and not row[-1] and t.fde[start]==end,"ledger")
        fn, = [f for f in rows if any("write_map_len" in s for _,_,_,s in f[2])==(start==BORROWED)]
        record = inspect(start,fn)
        record.update(source_offset=len(bodies),callers=callers[start])
        records.append(record)
        bodies += fn[1]
    return bodies, dict(work_item="RE-001",target_sha256=reader.SHA,records=records,helpers=helpers)


def build_delta(records,bodies_sha,census_sha):
    ev, src = REL + "/census.json", REL + "/bodies.bin"
    windows = []
    for i,r in enumerate(records):
        va,end = r["start"],r["end"]
        writer = "borrowed fallible buffer" if va==BORROWED else "owned Vec"
        windows.append(dict(id=WINDOW_PREFIX+format(va,"x"),target="node115",component="action-wire",
            start=va,end=end,label=f"Outcome SetSubDeployerInput MessagePack serialization ({writer})",
            source_kind="Rust 1.95.0 ThinLTO, serde 1.0.229 and rmp-serde 1.3.0",
            boundary_basis="Complete .text FDE with sequence calls, five variant paths and equal unwind",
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
