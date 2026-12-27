"""Verify referrer iterator advancement in six cleanup loops."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x4535f30 3 104', '0x3d950f0 2 104', '0x3d5b5c0 1 104', 'registered 3 561 525 525']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

shard = Path("research/byte-windows/foundation-referrer-drop-loops.json")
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
    ident = f"node115-referrer-drop-loops-{s:x}"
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
                         label=f"Referrer row: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and destination",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


def census(slug, digest):
    raw = (here.parent / ("RE-004-fees-" + slug) / "census.json").read_bytes()
    check(sha(raw) == digest, slug)
    return json.loads(raw)


first = census("schedule-drop", "8dcaa12a11c885b8918d8514ad635ab567e50e79e1369bfa50700c824a210076")
other = census("referrer-bulk", "09d388afa13b7c69c4e7465c19888dd80943e22d59af549790b6df71c129c3bf")
rows = [first["unregistered_row"], *other["excluded"][1:3]]
funcs = {r["symbol"]: (bytes.fromhex(r["source_hex"]), r["relocations"]) for r in rows}
check(len(funcs) == 3 and len({v[0] for v in funcs.values()}) == 1, "shared body")
loops = {
    0x3d5b5c0: [(0x3d62850, 0x3d629dc, "r14", "rbx")],
    0x3d950f0: [(0x3d82030, 0x3d821ac, "r15", "rbx"),
                (0x3da69e0, 0x3da6b2c, "rbx", "r15")],
    0x4535f30: [(0x45300f0, 0x453022c, "rbx", "r15"),
                (0x458fc90, 0x458ff7c, "r15", "rbx"),
                (0x458fc90, 0x458ff9c, "r15", "rbx")],
}
expected = [0x64df4a0, 0x64df4a0, 0x3905a40]
for row in rows:
    s = row["start"]
    name = row["symbol"]
    body, rel = funcs[name]
    check(sha(body) == row["source_body_sha256"], s)
    check([v["symbol_va"] for v in rel] == expected, s)
    for start, pc, current, next_reg in loops[s]:
        op = {i.address: (i.mnemonic, i.op_str) for i in decoder.disasm(data(start), start)}
        check(op[pc-12][0] == "dec" and op[pc-9][0] == "je", pc)
        check(op[pc-7] == ("lea", f"{next_reg}, [{current} + 0x68]"), pc)
        check(op[pc-3] == ("mov", f"rdi, {current}") and op[pc] == ("call", hex(s)), pc)
        check(op[pc+5] == ("mov", f"{current}, {next_reg}"), pc)
        check(op[pc+8] == ("jmp", hex(pc-12)), pc)
    for alternate in loops:
        if alternate != s:
            check(slots(data(s), alternate, rel) != expected, "wrong placement")
    print(hex(s), len(loops[s]), 104)
    register(s, name, hex(s), expected, dict(loops=loops[s], stride=104))
unwind = 0x4548960
ops = {i.address: (i.mnemonic, i.op_str) for i in decoder.disasm(data(unwind), unwind)}
check(ops[0x4548a8d] == ("call", "0x4535f30") and ops[0x4548a95] == ("call", "0x63f0a50"), "resume")
check(len({sha(data(s)) for s in loops}) == 3, "placements")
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
