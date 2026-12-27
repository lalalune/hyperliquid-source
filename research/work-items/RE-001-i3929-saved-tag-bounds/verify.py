"""Compare saved item tags across six cursor wrappers on normal and unwind paths."""
import csv
import os
import re
import shutil
import tomllib
import hashlib
import json
from pathlib import Path
import runpy
import struct
import sys
import tempfile

import capstone


sys.path.insert(0, "tools")
from byte_progress import compare, load_registry
from elf_index import sections
from packet_files import unchanged


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
import subprocess

EXPECTED_OFFLINE_LOG_EXACT = ['0x1c5cfb0 0x282b3d0 0x1c56b50 272 134', '0x34abea0 0x3d63e10 0x34a63a0 272 134', '0x4c325d0 0x59d1f30 0x4c2c400 272 134', '0x1c57de0 0x2824fc0 0x1c5b680 208 2', '0x34a74b0 0x3d62400 0x34aa630 208 2', '0x4c2d500 0x59d4c30 0x4c30c00 208 2', 'registered 6 510 408 390']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-saved-tag-bounds.json")
index = Path("research/byte-windows.json")
evidence = here / "records.json"
archive = here / "bodies.bin"
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


def slots(body, s, rel):
    return [s + r["offset"] + 4 + struct.unpack_from("<i", body, r["offset"])[0] for r in rel]


check(sys.argv[1:] in ([], ["--emit"]), "expected optional --emit")
emit = bool(sys.argv[1:])
elf = Path("artifacts/node/115/hl-node").read_bytes()
fde = Path("work/index/node-115-fde.tsv").read_bytes()
check(sha(elf) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node")
check(sha(fde) == "bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447", "index")
ends = {int(r["start_va"], 16): int(r["end_va"], 16)
        for r in csv.DictReader(fde.decode().splitlines(), delimiter="\t") if r["section"] == ".text"}
sec = {s["name"]: s for s in sections(elf)}
shift = sec[".text"]["offset"] - sec[".text"]["address"]


def data(s):
    return elf[s+shift:ends[s]+shift]


def branches(body):
    return [(i.address, i.mnemonic, i.operands[0].imm) for i in decoder.disasm(body, 0)
            if i.mnemonic.startswith("j") and i.mnemonic != "jmp"]


windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected = [], []
archive_data = bytearray()


def matches(w, dst):
    """Does the window of another packet agree with these target bytes outside its relocations?"""
    begin, rel = w["source"].get("offset", 0), []
    if w.get("relocations"):
        rel = json.loads(Path(w["relocations"]["path"]).read_bytes())
        for step in w["relocations"]["pointer"]:
            rel = rel[step]
    body = Path(w["source"]["path"]).read_bytes()[begin:begin+w["source"].get("length", len(dst))]
    return compare(body, dst, rel)["relocation_qualified"]


def register(s, name, key, expected, context):
    body, rel = funcs[name]
    dst = data(s)
    ident = f"node115-saved-tag-bounds-{s:x}"
    others = [w for w in windows if w["start"] < ends[s] and s < w["end"] and w["id"] != ident]
    check(all((w["start"], w["end"]) == (s, ends[s]) and matches(w, dst) for w in others), hex(s))
    check(all(r["width"] == 4 and r["addend"] == -4 and body[r["offset"]:r["offset"]+4] == bytes(4)
              for r in rel), rel)
    check(slots(dst, s, rel) == expected, key)
    result = compare(body, dst, rel)
    check(result["relocation_qualified"] and branches(body) == branches(dst), key)
    for pos in range(len(dst)):
        bad = bytearray(dst)
        bad[pos] ^= 1
        masked = any(r["offset"] <= pos < r["offset"]+4 for r in rel)
        check(compare(body, bad, rel)["relocation_qualified"] == masked, pos)
        check(not masked or slots(bad, s, rel) != expected, pos)
    offset = len(archive_data)
    archive_data.extend(body)
    records.append(dict(start=s, end=ends[s], source_offset=offset, symbol=name, relocations=rel,
                        key=key, comparison=result, edges=expected, context=context, branches=branches(dst),
                        source_body_sha256=sha(body), target_body_sha256=sha(dst)))
    if others:  # another packet registers this complete body: keep the record, add no second window
        return
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-core",
                         label=f"Saved item: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and nested release",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


with tempfile.TemporaryDirectory(dir="work") as folder:
    p = Path(folder)
    (p / "probe.rs").write_bytes((here / "probe.rs").read_bytes())
    subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                    "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0",
                    "-Clto=thin", "-Ccodegen-units=16", "-Cllvm-args=-inline-threshold=450",
                    "-Cllvm-args=-rotation-max-header-size=2", "-Csave-temps", "-Clinker=true",
                    "--out-dir", str(p), str(p / "probe.rs")], check=True)
    funcs = {}
    for obj in p.glob("probe.probe.*rcgu.o"):
        for k,(b,r) in extract(obj,"5Owner").items():
            if len(b) in (83,87) and "drop_in_place" in k:
                funcs[k]=b,r
from map_probe_symbols import portable_name
def stable(symbol):
    if re.fullmatch(r"anon\.[0-9a-f]{32}\.[0-9]+(?:\.llvm\.[0-9]+)?", symbol):
        return "anon." + symbol.split(".")[2]
    return portable_name(symbol)

funcs = {stable(k): (b, [dict(f, symbol=stable(f["symbol"])) for f in fields])
         for k, (b, fields) in funcs.items()}
check(len(funcs)==2,list(funcs))
def code(addr):
    return {i.address-addr:i for i in decoder.disasm(data(addr),addr)}
rows = [
    (0x1c5cfb0,0x282b3d0,0x1c56b50,272,0x1d13820,2252),
    (0x34abea0,0x3d63e10,0x34a63a0,272,0x35411d0,2274),
    (0x4c325d0,0x59d1f30,0x4c2c400,272,0x4d08d80,2252),
    (0x1c57de0,0x2824fc0,0x1c5b680,208,0x1d3ff90,3098),
    (0x34a74b0,0x3d62400,0x34aa630,208,0x355bca0,2666),
    (0x4c2d500,0x59d4c30,0x4c30c00,208,0x4ccdb60,3098),
]
for s,cursor,item,size,parent,off in rows:
    big = size==272
    name, = [k for k in funcs if ("Kj0_" if big else "Kj3_") in k]
    call = code(parent)[off]
    check(call.mnemonic=="call" and call.op_str==hex(s),"caller")
    dec = code(s)
    check(dec[7].operands[1].imm==size and dec[14].op_str==hex(cursor),"cursor")
    last = 134 if big else 2
    for pos in (19,53 if big else 55):
        op = dec[pos]
        check(op.mnemonic=="cmp" and op.disp==(0 if big else 24) and op.operands[1].imm==last,"tag")
    check(dec[45 if big else 47].op_str==dec[64 if big else 68].op_str==hex(item),"exits")
    print(hex(s),hex(cursor),hex(item),size,last)
    register(s,name,f"cursor at {size}, max tag {last}",[cursor,item,item,0x63f0a50,0x64df4c0],
             dict(caller=parent,offset=off,last=last))
print("registered", len(records), len(archive_data),
      sum(r["comparison"]["raw_equal_bytes"] for r in records),
      sum(r["comparison"]["equal_non_relocation_bytes"] for r in records))
files = {archive: archive_data, evidence: encode(dict(target_sha256=sha(elf), records=records)),
         shard: encode(dict(schema_version=1, windows=selected))}
db = json.loads(index.read_bytes())
for file in (archive, evidence):
    db["evidence_sha256"][str(file)] = sha(files[file])
if str(shard) not in db["shards"]:
    db["shards"].append(str(shard))
files[index] = encode(db)
for file, data in files.items():
    if emit:
        file.write_bytes(data)
    else:
        check(unchanged(file, data), file)
