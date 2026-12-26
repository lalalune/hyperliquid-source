"""Check iterator spacing through normal and exceptional exits."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['pair 344 688 direct sites 11', 'advance [54, 86, 118, 166, 198]', 'registered 1 230 203 198']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

shard = Path("research/byte-windows/foundation-spot-iterator-pair.json")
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
    ident = f"node115-spot-iterator-pair-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-core",
                         label=f"Spot stream cleanup: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and destination",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


prior = here.parent / "RE-004-node115-spot-owner-linked"
meta = (prior / "records.json").read_bytes()
raw = (prior / "bodies.bin").read_bytes()
check(sha(meta) == "6a91057e38163596c352ca1d4cf9de757e32f35d9fc5c9068493e55463560d6f", "records")
check(sha(raw) == "52e854cf8ba53643aa116d2793974627a2fffcb3e45a238a66d4f907e2da87e9", "archive")
s = 0x2313440
row, = [r for r in json.loads(meta)["records"] if r["start"] == s]
name = row["name"]
body = raw[4951:5181]
check(row["source_offset"] == 4951 and sha(body) == row["source_sha256"], "section")
funcs = {name: (body, row["fields"])}
sites = {
    0x22b3d40: [0x22b3e57],
    0x22fe930: [0x22fe95e, 0x22fe974, 0x22fe986],
    0x2315e80: [0x23163ed],
    0x2359710: [0x235984d, 0x235985c, 0x235988e, 0x23598a0, 0x23598ed, 0x2359909],
}
ops = {}
for start, refs in sites.items():
    check(any(w["start"] == start and w["end"] == ends[start] for w in windows), start)
    code = {i.address: (i.mnemonic, i.op_str) for i in decoder.disasm(data(start), start)}
    check([(pc, op) for pc, (op, arg) in code.items() if arg == hex(s)]
          == [(pc, "jmp" if pc == 0x22fe974 else "call") for pc in refs], start)
    ops.update(code)
stride = 0x1a8 - 0x50
for pc, offset in [(0x2359889, 0x50), (0x2359898, 0x1a8), (0x23598e5, 0x1a8)]:
    check(ops[pc] == ("lea", f"rdi, [rsp + {offset:#x}]"), pc)
for reg, pcs in [("rbx", (0x22fe963, 0x22fe97c)), ("r14", (0x2359852, 0x23598ff))]:
    for pc in pcs:
        check(ops[pc] == ("add", f"{reg}, {stride:#x}"), pc)
check(ops[0x22fe937] == ("mov", f"rdi, qword ptr [rdi + {2*stride:#x}]"), "next field")
inner = {i.address-s: (i.mnemonic, i.op_str) for i in decoder.disasm(data(s), s)}
for pc, reg, off in [(30, "r14", 208), (105, "rbx", 104), (184, "rbx", 104)]:
    check(inner[pc] == (("lea", "r14, [rbx + 0xd0]") if reg == "r14"
                        else ("add", f"rbx, {off:#x}")), pc)
advance = 0x2444c50
check(any(w["start"] == advance and w["end"] == ends[advance] for w in windows), "advance")
loops = [54, 86, 118, 166, 198]
check([pc for pc, op in inner.items() if op == ("call", hex(advance))] == loops, loops)
for pc in loops:
    length = 11 if pc in [54, 86] else 10
    check(inner[pc+length] == ("jne", hex(s+pc-6)), pc)
expected = [advance]*5 + [0x63f0a50, 0x64df4c0, 0x64df4c0]
check([int(x, 16) for x in row["targets"]] == expected, "destinations")
print("pair", stride, 2*stride, "direct sites", sum(map(len, sites.values())))
print("advance", loops)
register(s, name, "paired spot iterators", expected, dict(sites=sites, stride=stride, loops=loops))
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
