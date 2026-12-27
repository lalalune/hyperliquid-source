"""Check the 22-byte row builder and the post-deduplication threshold."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['threshold 64 vs 63 at +151', 'registered 1 412 384 380']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-map-builder22.json")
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


def register(s, name, key, expected, context):
    body, rel = funcs[name]
    dst = data(s)
    ident = f"node115-map-builder22-{s:x}"
    check(not any(w["start"] < ends[s] and s < w["end"] and w["id"] != ident for w in windows), hex(s))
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
    selected.append(dict(id=ident, target="node115", component="foundation",
                         label=f"Map builder: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and decoder",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


def build(source):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "probe.rs").write_text(source)
        (path / "order.rs").write_text((here / "order.rs").read_text())
        subprocess.run(["rustc","+1.95.0","--target","x86_64-unknown-linux-gnu","--crate-type=rlib","-O","-Coverflow-checks=true","-Cembed-bitcode=yes","order.rs"],cwd=tmp,check=True)
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--extern","order=liborder.rlib","--crate-type", "bin", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=16", "-Csymbol-mangling-version=v0",
                        "-Cllvm-args=-inline-instr-cost=7", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        funcs = {}

        for obj in path.glob("probe.probe.*.rcgu.o"):
            funcs.update(extract(obj,"normalize"))
        return funcs


source = (here / "probe.rs").read_text()
funcs = build(source)
control = build(source.replace("> 64", "> 63"))
name, = [k for k in funcs if k.endswith("9normalize")]
body, rel = funcs[name]
alt, fields = control[name]
s = 0x3c6d480
check(len(body) == len(alt) == 412 and rel == fields, "control")
check(compare(alt, data(s), fields)["non_relocation_difference_offsets"] == [151], "limit")
check((body[151], alt[151]) == (64, 63), "threshold")
print("threshold 64 vs 63 at +151")
check([(r["offset"], r["kind"]) for r in rel] == [
    (74, 4), (129, 4), (198, 4), (249, 4), (301, 4), (320, 9), (400, 9), (408, 4)], rel)
for r, part in zip(rel, ["gather", "dedup_by", "BTreeMap", "shrink_to", "insertion_sort",
                         "driftsort_main", "_rjem_sdallocx", "_Unwind_Resume"]):
    check(part in r["symbol"], r)
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
check(relative[0x64e9170] == 0x36ec7a0 and relative[0x64df4a0] == 0x635de30, "slots")
for addr in (0x3881c40, 0x4563bc0, 0x436d780, 0x36ec7a0):
    check(any(w["start"] == addr and w["end"] == ends[addr] for w in windows), addr)
ops = {i.address: (i.mnemonic, i.op_str) for i in decoder.disasm(data(0x3698ee0), 0x3698ee0)}
check(ops[0x369900e] == ("lea", "rdi, [rsp + 0xc8]"), "output")
check(ops[0x3699016] == ("lea", "rsi, [rsp + 8]"), "input")
check(ops[0x369901b] == ("call", "0x3c6d480"), "builder")
loads = [(i.mnemonic, i.operands[1].mem.disp)
         for i in decoder.disasm(data(0x3d9dda0), 0x3d9dda0)
         if i.address in (0x3d9ddb4, 0x3d9ddb7, 0x3d9ddbb)]
check(loads == [("movups", d) for d in (0, 16, 32)], loads)
dedup = next(b for k, (b, r) in funcs.items() if "dedup_by" in k and not r)
check(dedup == data(0x3d9b280), "22-byte deduplication")
register(s, name, "22-byte rows", [0x3d9dda0, 0x3d9b280, 0x3881c40, 0x4563bc0, 0x436d780,
         0x64e9170, 0x64df4a0, 0x63f0a50], dict(caller=0x3698ee0, call=0x369901b,
         dedup_sha256=sha(dedup), control_sha256=sha(alt), control_offset=151))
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
