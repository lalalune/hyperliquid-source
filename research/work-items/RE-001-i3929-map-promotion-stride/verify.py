"""Verify the row width across promotion, both sorts and both releases."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['stride 48 witnesses 5 stack rows 85', 'registered 1 418 384 382']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

shard = Path("research/byte-windows/foundation-map-promotion-stride.json")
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
    ident = f"node115-map-promotion-stride-{s:x}"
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
                         label=f"BTreeMap promotion: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and destination",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


meta = (here.parent / "RE-001-node115-l1map-oracle-entries/census.json").read_bytes()
check(sha(meta) == "198a344e8c3f5b2caa3b89e86b2c3e398449d2938275f550c89b811e1dfed30e", "promotion")
r = json.loads(meta)["promotion_controls"]["0x3cc83c0"]
s, parent, small, large = 0x387e760, 0x3cc83c0, 0x4370010, 0x36f0d60
name = r["symbol"]
body = bytes.fromhex(r["source"])
check(r["start"] == s and sha(body) == r["source_body_sha256"], name)
funcs = {name: (body, r["relocations"])}
expected = [0x3dcbe40, 0x64df480, 0x353a200, 0x64df4a0, small, 0x64df490, 0x64e9240, 0x64df4a0, 0x63f0a50]
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
bindings = {0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64df490: 0x141e251, 0x64e9240: large}
check(all(relative[k] == v for k, v in bindings.items()), "slots")
ops = {i.address: (i.mnemonic, i.op_str) for p in (s, parent, small, large)
       for i in decoder.disasm(data(p), p)}
for pc, mnemonic, args in [
        (0x3cc8555, "lea", "rdi, [rsp + 8]"), (0x3cc855a, "lea", "rsi, [rsp + 0x20]"),
        (0x3cc855f, "call", hex(s)), (0x387e796, "test", "r15, r15"), (0x387e799, "je", "0x387e84d"),
        (0x387e7ae, "cmp", "r15, 1"), (0x387e7b2, "jne", "0x387e88d"),
        (0x387e88d, "cmp", "r15, 0x15"), (0x387e891, "jae", "0x387e8bf"),
        (0x387e8a3, "call", hex(small)), (0x387e8a8, "jmp", "0x387e7b8"),
        (0x387e8d0, "jmp", "0x387e7b8"), (0x387e7bd, "mov", "edi, 0x220"),
        (0x387e835, "call", "0x353a200"), (0x387e847, "mov", "qword ptr [rbx + 0x10], rax")]:
    check(ops[pc] == (mnemonic, args), pc)
witnesses = [
    (0x387e7fc, "rax, [r15 + r15*2]", 0x387e800, "rax, 4"),
    (0x387e86f, "rsi, [rax + rax*2]", 0x387e86b, "rax, 4"),
    (0x387e8eb, "rsi, [r12 + r12*2]", 0x387e8e7, "r12, 4"),
    (0x4370029, "rax, [rsi + rsi*2]", 0x437002d, "rax, 4"),
    (0x36f0dae, "r15, [rcx + rcx*2]", 0x36f0daa, "rcx, 4")]
for lea, a, shift_pc, b in witnesses:
    check(ops[lea] == ("lea", a) and ops[shift_pc] == ("shl", b), lea)
stride = 3 << 4
check(ops[0x36f0d69] == ("sub", "rsp, 0x1000"), "stack")
check(ops[0x36f0da0] == ("mov", f"ecx, {4096//stride:#x}"), "capacity")
check(ops[0x36f0d97] == ("cmp", f"r12, {4096//stride+1:#x}"), "spill")
print("stride", stride, "witnesses", len(witnesses), "stack rows", 4096//stride)
register(s, name, "48-byte rows", expected, dict(caller=parent, witnesses=witnesses, slots=list(bindings.items())))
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
