"""#3929, static node 115 USDC scale MessagePack serialization."""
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
WINDOW_PREFIX = "node115-usdc-scale-rmp-"
spec = importlib.util.spec_from_file_location(
    "reader", ITEMS / "RE-002-node115-json-l1map-pair-seq/compare.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
sha, require = reader.digest, reader.require
from byte_progress import compare
import unwind_compare_115 as unwind

START, END = 0x46a6b50, 0x46a6c78
PARENT, SITE = 0x44f8980, 0x44f89e2
UINT, RESERVE = 0x3d51450, 0x43bd910
SYMBOL = "scale_probe..Scale$u20$as$u20$serde_core..ser..Serialize$GT$9serialize"


def build(path, units):
    import os
    require(not path.exists(), "use a fresh target directory")
    env = dict(os.environ, CARGO_TARGET_DIR=str(path.resolve()), RUSTFLAGS="-Csave-temps")
    subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "-j2", "--release",
                    "--manifest-path", str(HERE / "probe/Cargo.toml"), "--", f"-Ccodegen-units={units}"],
                   env=env, check=True)


def objects(path):
    for obj in sorted((path / "release/deps").glob("scale_probe-*.scale_probe.*.rcgu.o")):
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


def check(path, control):
    t = reader.Target()
    image = unwind.Image(t.b, unwind.TARGET_NAMES)
    with (ITEMS / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        row, = [r for r in csv.reader(f, delimiter="\t") if r[0] == hex(START)]
    require(row[1:4] == [hex(END), str(END-START), ""] and not row[-1], "ledger")
    require(t.fde[START] == END and t.fde[PARENT] == 0x44f8a45, "FDEs")
    caller = t.read(PARENT, t.fde[PARENT]-PARENT)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = {a:(n,op) for a,n,op,_ in md.disasm_lite(caller, PARENT)}
    require(ins[SITE] == (5, "jmp") and t.read(SITE,1) == b"\xe9"
            and SITE+5+struct.unpack("<i",t.read(SITE+1,4))[0] == START, "tail edge")
    key = t.read(0x44f89c3, 8) + t.read(0x44f89b4, 8)[2:]
    require(key == b"usdc_ntl_scale" and t.read(0x44f899e,4).hex() == "c60431ae", "field")
    funcs = list(objects(path))
    name, code, ops, data = next(x for x in funcs if SYMBOL in x[0])
    require(sum(SYMBOL in x[0] for x in funcs) == 1 and len(code) == END-START, "one serializer")
    target = t.read(START,len(code))
    masks = fields(ops)
    stats = compare(code,target,masks)
    require(stats["relocation_qualified"] and stats["relocation_bytes"] == 16, "serializer")
    require([q for q,_,_,_ in ops] == [113,185,230,276], "offsets")
    bindings = []
    for (q,k,a,sym),dest in zip(ops,[UINT,RESERVE,RESERVE,RESERVE],strict=True):
        part = "3rmp6encode4uint10write_uint" if dest == UINT else "7reserve21do_reserve_and_handle"
        require(part in sym and (k,a) == (4,-4) and target[q-1] == 232, "symbol")
        def resolve(body):
            return START+q+4+struct.unpack_from("<i",body,q)[0]
        require(resolve(target) == dest and dest in t.fde, "destination")
        corrupt = bytearray(target)
        corrupt[q] ^= 1
        require(compare(code,corrupt,masks)["relocation_qualified"] and resolve(corrupt) != dest, "operand control")
        bindings.append(dict(symbol=sym.split("17h")[0], dest=hex(dest), operand=target[q:q+4].hex()))
    for q in (0,0x26,0x3a,0x6f):
        corrupt = bytearray(target)
        corrupt[q] ^= 1
        require(not compare(code,corrupt,masks)["relocation_qualified"], "opcode or literal control")
    record = dict(start=START,end=END,source_offset=0,symbol=name.split("17h")[0],source_body_sha256=sha(code),
                  target_body_sha256=sha(target),target_hex=target.hex(),relocations=masks,
                  comparison=stats,bindings=bindings,frame=frame(data,name,image.frame(START)))
    # Require the actual called symbols, not a closest body chosen by bytes.
    rname, reserve, rr, obj = next(x for x in funcs if x[0] == ops[1][-1])
    require(all(x[-1] == rname for x in ops[1:]) and len(reserve) == t.fde[RESERVE]-RESERVE, "reserve")
    rstats = compare(reserve,t.read(RESERVE,len(reserve)),fields(rr))
    require(rstats["relocation_qualified"], "reserve helper")
    rs = dict(source=reserve.hex(),relocations=fields(rr),comparison=rstats,
              frame=frame(obj,rname,image.frame(RESERVE)))
    _, uint, ur, _ = next(x for x in funcs if x[0] == ops[0][-1])
    require(len(uint) == 926 and t.fde[UINT]-UINT == 901, "unmatched integer helper")
    packet = ITEMS / "RE-005-node115-wave20-rmp-serde-a-census"
    prior, = [r for r in json.loads((packet/"windows.json").read_bytes())["records"] if r["start"] == UINT]
    off = prior["source_offset"]
    other = (packet/"bodies.bin").read_bytes()[off:off+901]
    require(prior["end"] == t.fde[UINT] and sha(other) == prior["source_body_sha256"]
            and "10write_uint" in prior["source_symbol"], "prior uint")
    alt = compare(other,t.read(UINT,len(other)),prior["relocations"])
    require(alt["relocation_qualified"], "separate uint object")
    negative, = [b for s,b,_,_ in objects(control) if SYMBOL in s]
    require(len(negative) == 278, "one CGU control")
    return code, dict(work_item="RE-001", target_sha256=reader.SHA, records=[record],
                      caller=dict(start=hex(PARENT),site=hex(SITE),body=caller.hex(),field=key.decode()),
                      reserve=rs, uint=dict(source=uint.hex(),fields=fields(ur),target_bytes=901,
                      target_sha256=sha(t.read(UINT,901)), prior_packet=packet.name,
                      prior_body_sha256=sha(other), prior_offset=off, prior_comparison=alt),
                      one_cgu=negative.hex())


def build_delta(records, bodies_sha, census_sha):
    ev, src = REL + "/census.json", REL + "/bodies.bin"
    r, = records
    if not census_sha: raise ValueError("empty census sha")
    w = dict(id=WINDOW_PREFIX+"46a6b50", target="node115", component="assets",
             start=START,end=END,label="USDC notional scale MessagePack serializer (f64, unsigned zero)",
             source_kind="Rust 1.95.0 ThinLTO, serde 1.0.229 and rmp-serde 1.3.0",
             boundary_basis="Complete .text FDE with usdc_ntl_scale tail caller and matching unwind",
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
        for label, units in (("a",2), ("b",2), ("control",1)):
            build(root/label, units)
    code, doc = check(root/"a",root/"control")
    require((code, doc) == check(root/"b",root/"control"), "repeat comparison")
    for name, data in [("bodies.bin",code),("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(sha(data), name)
    print(doc["records"][0]["comparison"])
