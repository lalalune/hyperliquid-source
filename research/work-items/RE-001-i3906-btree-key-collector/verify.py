"""Check the key collector against three iterator widths."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['key 16 collector 258 step 545 differences length', 'key 24 collector 258 step 534 differences 50', 'key 20 collector 258 step 534 differences 0', 'registered 1 258 234 234']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-btree-key-collector.json")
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
    ident = f"node115-btree-key-collector-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-alloc",
                         label=f"BTreeMap: {key}",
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
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--crate-type", "cdylib", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=1", "-Csymbol-mangling-version=v0",
                        "-Cllvm-args=-inline-threshold=100", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        funcs = {}

        for obj in path.glob("*probe*.rcgu.o"):
            funcs.update(extract(obj,"gather|Iterator4next"))
        return funcs

source = (here / "probe.rs").read_text()
s = 0x3dbd970
step = 0x37c5980
controls = []
for width in (16, 24, 20):
    funcs = build(source.replace("u8; 20", f"u8; {width}"))
    name, = [k for k in funcs if k.endswith("6gather")]
    body, rel = funcs[name]
    check([(r["offset"], r["kind"]) for r in rel] == [
        (62, 9), (85, 9), (164, 4), (220, 9), (246, 9), (254, 4)], rel)
    check(compare(body, data(s), rel)["relocation_qualified"], width)
    child = rel[2]["symbol"].removeprefix(".text.")
    check("Iterator4next" in child and "btree" in child, child)
    b, r = funcs[child]
    check(len(b) == (545 if width == 16 else 534), width)
    if width == 16:
        result = "length"
    else:
        delta = compare(b, data(step), r)["non_relocation_difference_offsets"]
        check(bool(delta) == (width == 24), delta)
        result = len(delta)
    print("key", width, "collector", len(body), "step", len(b), "differences", result)
    controls.append(dict(width=width, collector_sha256=sha(body), step_sha256=sha(b),
                         step_length=len(b), result=result))
check(len({x["collector_sha256"] for x in controls}) == 1, "same collector")
check(any(w["start"] == step and w["end"] == ends[step] for w in windows), "registered step")
check(slots(data(step), step, r) == [0x646ebd8, 0x64df830, 0x646aa60, 0x64df830], "iterator")
syms = [x["symbol"] for x in rel]
check(syms[0] == syms[3] and "handle_error" in syms[0], syms)
check(syms[1] == "_rjem_malloc" and syms[4:] == ["_rjem_sdallocx", "_Unwind_Resume"], syms)
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
for slot, dest in [(0x64df498, 0x141e264), (0x64df480, 0x6355830), (0x64df4a0, 0x635de30),
                   (0x646ebd8, 0x43a956), (0x646aa60, 0x43a956), (0x64df830, 0x1680c10)]:
    check(relative[slot] == dest, slot)
callers = []
for parent, pc, arg, disp in [(0x446c200, 0x446c3fa, 0x446c3f2, 0x430),
                              (0x4479a20, 0x4479aaf, 0x4479aa7, 8),
                              (0x4479a20, 0x4479b67, 0x4479b5f, 8),
                              (0x44dcd90, 0x44dceb5, 0x44dcead, 0x18)]:
    ops = {i.address: i for i in decoder.disasm(data(parent), parent)}
    check(ops[pc].mnemonic == "call" and ops[pc].op_str == hex(s), pc)
    check(ops[arg].mnemonic == "lea" and ops[arg].op_str.startswith("rsi, [rsp")
          and ops[arg].operands[1].mem.disp == disp, pc)
    callers.append(dict(parent=parent, call=pc, argument=arg, displacement=disp))
register(s, name, "collect key references", [0x64df498, 0x64df480, step, 0x64df498, 0x64df4a0,
         0x63f0a50], dict(callers=callers, controls=controls))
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
