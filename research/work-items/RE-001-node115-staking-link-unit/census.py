"""#3929, static node 115 staking link MessagePack bare tag."""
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
WINDOW_PREFIX = "node115-staking-link-unit-"
spec = importlib.util.spec_from_file_location(
    "reader", ITEMS / "RE-002-node115-json-l1map-pair-seq/compare.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
sha, require = reader.digest, reader.require
from byte_progress import compare
import unwind_compare_115 as unwind


START, END = 0x4683bb0, 0x4683c71
PARENT, SITE = 0x2f3c870, 0x2f3c933
ANY, INVALID = 0x32624a0, 0x3046ce0
SYMBOL = "link_probe..StakingLink$GT$..deserialize..__Visitor"


def build(path, units):
    import os
    require(not path.exists(), "use a fresh target directory")
    env = dict(os.environ, CARGO_TARGET_DIR=str(path.resolve()), RUSTFLAGS="-Csave-temps")
    subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "-j2", "--release",
                    "--manifest-path", str(HERE / "probe/Cargo.toml"), "--", f"-Ccodegen-units={units}"],
                   env=env, check=True)


def objects(path):
    for obj in sorted((path / "release/deps").glob("link_probe-*.link_probe.*.rcgu.o")):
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


def table(obj, name):
    (sec, size), = [(i,z) for n,_,i,_,z in obj.syms if n == name and i]
    off = obj.sh[sec][4]
    require(size == 16 and obj.b[off+8:off+16] == (12).to_bytes(8,"little"), "table size")
    (q,k,a,s), = obj.rela[sec]
    require((q,k,a) == (0,1,0), "R_X86_64_64 field")
    _,_,i,v,_ = obj.syms[s]
    pos = obj.sh[i][4] + v
    return obj.b[pos:pos+12]


def check(path):
    t = reader.Target()
    image = unwind.Image(t.b, unwind.TARGET_NAMES)
    with (ITEMS / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        row, = [r for r in csv.reader(f, delimiter="\t") if r[0] == hex(START)]
    require(row[1:4] == [hex(END), str(END-START), ""] and not row[-1], "ledger")
    require(t.fde[START] == END and t.fde[PARENT] == 0x2f3ca9b, "FDEs")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    def edge(f,site,to):
        ins = {a:(n,op) for a,n,op,_ in md.disasm_lite(t.read(f,t.fde[f]-f),f)}
        require(ins[site] == (5,"call") and t.read(site,1) == b"\xe8" and to in t.fde
                and site+5+struct.unpack("<i",t.read(site+1,4))[0] == to, "direct call")
        return [hex(f),hex(site),hex(to),t.read(site,5).hex()]
    calls = [edge(PARENT,SITE,START), edge(ANY,0x32628c1,0x468cb90),
             edge(ANY,0x3262976,0x468cd50), edge(INVALID,0x3046d3d,0x3046740)]
    require(t.rela[0x6464f40][0:2] == (8,0) and t.read(t.rela[0x6464f40][2],14)
            == b"struct variant", "expected message")
    require(t.read(0x468cdc6,3) == bytes.fromhex("488d0d") and
            0x468cdcd+struct.unpack("<i",t.read(0x468cdc9,4))[0] == 0x6491e68, "variant table xref")
    variants = []
    for i, word in enumerate((b"Requested", b"TradingUser", b"StakingUser")):
        addr = 0x6491e68 + 16*i
        require(t.rela[addr][:2] == (8,0) and t.read(t.rela[addr][2],len(word)) == word
                and int.from_bytes(t.read(addr+8,8),"little") == len(word), "variant")
        variants.append((hex(addr),word.decode()))
    funcs = list(objects(path))
    visits = [x for x in funcs if SYMBOL in x[0] and "10visit_enum17h" in x[0]]
    require(sorted(len(x[1]) for x in visits) == [147,193], "map and unit controls")
    name, code, ops, data = next(x for x in visits if any("14struct_variant" in op[-1] for op in x[2]))
    target = t.read(START, END-START)
    masks = fields(ops)
    stats = compare(code,target,masks)
    require(stats["relocation_qualified"] and stats["relocation_bytes"] == 28, "visit_enum")
    require([q for q,_,_,_ in ops] == [24,121,137,146,162,171,187], "offsets")
    bindings = []
    for (q,k,a,sym),dest in zip(ops,[ANY,0x64919a8,INVALID,0x64919a8,INVALID,0x64919b8,INVALID],strict=True):
        def resolve(body):
            return START+q+4+struct.unpack_from("<i",body,q)[0]
        require(resolve(target) == dest and a == -4, "destination")
        corrupt = bytearray(target)
        corrupt[q] ^= 1
        require(compare(code,corrupt,masks)["relocation_qualified"] and resolve(corrupt) != dest, "operand control")
        rec = dict(dest=hex(dest),operand=target[q:q+4].hex())
        if dest in (ANY, INVALID):
            part = "9any_inner" if dest == ANY else "14struct_variant"
            require(part in sym and k == 4 and target[q-1] == 232, "symbol")
            (_,body,rels,obj), = [x for x in funcs if x[0] == sym]
            rec.update(symbol=sym.split("17h")[0], length=len(body), source=body.hex(),
                       fields=fields(rels), target_length=t.fde[dest]-dest)
            if dest == INVALID:
                helper = compare(body,t.read(dest,t.fde[dest]-dest),fields(rels))
                require(helper["relocation_qualified"], "error helper")
                rec.update(comparison=helper,frame=frame(obj,sym,image.frame(dest)))
        else:
            require(k == 2 and t.rela[dest][:2] == (8,0), "PC32 and RELATIVE")
            field = table(reader.Object(data),sym)
            require(field == (b"staking_user" if dest == 0x64919a8 else b"trading_user")
                    and t.read(t.rela[dest][2],12) == field and int.from_bytes(t.read(dest+8,8),"little")==12,
                    "field pointer and length")
            rec.update(key=field.decode(),string_va=hex(t.rela[dest][2]))
        bindings.append(rec)
    for q in (0,39,41,114,126,151,176,192):
        corrupt = bytearray(target)
        corrupt[q] ^= 1
        require(not compare(code,corrupt,masks)["relocation_qualified"], "stable control")
    record = dict(start=START,end=END,source_offset=0,symbol=name.split("17h")[0],source_body_sha256=sha(code),
                  target_body_sha256=sha(target),target_hex=target.hex(),relocations=masks,
                  comparison=stats,bindings=bindings,frame=frame(data,name,image.frame(START)))
    return code, dict(work_item="RE-001", target_sha256=reader.SHA, records=[record],
                      calls=calls,variants=variants,map_control=next(x[1].hex() for x in visits if len(x[1])==147))


def build_delta(records, bodies_sha, census_sha):
    ev, src = REL + "/census.json", REL + "/bodies.bin"
    r, = records
    if not bodies_sha: raise ValueError("empty bodies sha")
    w = dict(id=WINDOW_PREFIX+"4683bb0", target="node115", component="staking",
             start=START,end=END,label="StakingLink MessagePack visit_enum over UnitVariantAccess",
             source_kind="Rust 1.95.0 ThinLTO, serde 1.0.229 and rmp-serde 1.3.0",
             boundary_basis="Complete .text FDE with bare enum caller and matching unwind",
             target_body_sha256=r["target_body_sha256"], evidence=ev,
             source=dict(path=src,encoding="binary",offset=0,length=END-START,body_sha256=bodies_sha),
             relocations=dict(path=ev,pointer=["records",0,"relocations"]))
    return dict(windows=[w],evidence_sha256={ev:census_sha,src:bodies_sha})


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
    print(doc["records"][0]["comparison"])
