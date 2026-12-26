"""Check the JSON tag in the caller and both paths in the reader."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['tag offsets 8 45 fixed differences [80, 227]', 'accepted trailing bytes [9, 10, 13, 32]', 'registered 1 277 260 257']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

shard = Path("research/byte-windows/foundation-json-reader-tag.json")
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
    ident = f"node115-json-reader-tag-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="vendored-crates",
                         label=f"JSON reader tag: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and destination",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


meta = (here.parent / "RE-001-node115-heartbeat-config/records.json").read_bytes()
check(sha(meta) == "ff80c2a2ededdf1066bc6d735a18b743186479ba573baf7fe201313556dca993", "heartbeat")
s, control, caller = 0x5258aa0, 0x52580d0, 0x50dcaa0
rows = {r["start"]: r for r in json.loads(meta)["records"]}
r = rows[s]
name = r["symbol"]
body = bytes.fromhex(r["source"])
rel = [dict(x, width=4) for x in r["fields"]]
funcs = {name: (body, rel)}
expected = [0x526b810, 0x64df4a0, 0x5259050, 0x64df4a0, 0x63f0a50]
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
check(relative[0x64df4a0] == 0x635de30, "cleanup")
for p in (caller, control):
    check(any(w["start"] == p and w["end"] == ends[p] for w in windows), p)
ops = {i.address: i for p in (s, control, caller) for i in decoder.disasm(data(p), p)}
for pc, mnemonic, args in [
        (0x50dcca4, "lea", "rdi, [rsp + 0x60]"), (0x50dcca9, "lea", "rsi, [rsp + 0x20]"),
        (0x50dccae, "call", hex(s)), (0x50dccb3, "movzx", "eax, byte ptr [rsp + 0x8d]"),
        (0x50dccc0, "cmp", "al, 2"), (0x50dccc2, "jne", "0x50dccdf"),
        (0x50dccd1, "mov", "byte ptr [rbx + 0x2d], 2"), (0x50dcd08, "mov", "byte ptr [rbx + 0x2d], al"),
        (0x5258aee, "cmp", "byte ptr [rbx + 0x2d], 2"), (0x5258af2, "je", "0x5258b46"),
        (0x5258b25, "cmp", "rdi, 0x20"), (0x5258b29, "ja", "0x5258b66"),
        (0x5258b2b, "bt", "rsi, rdi"), (0x5258b2f, "jae", "0x5258b66"),
        (0x5258b79, "call", "0x5259050"), (0x5258b81, "mov", "byte ptr [rbx + 0x2d], 2")]:
    check((ops[pc].mnemonic, ops[pc].op_str) == (mnemonic, args), pc)
mask = ops[0x5258b0e].operands[1].imm
accepted = [b for b in range(256) if b <= 32 and (mask >> (b % 64)) & 1]
check(accepted == [9, 10, 13, 32], "trailing bytes")
diff = compare(bytes.fromhex(rows[control]["source"]), data(s), rel)["non_relocation_difference_offsets"]
check(diff == [80, 227], diff)
for pos in diff:
    check(data(control)[pos] == 8 and body[pos] == 45, pos)
check(slots(data(control), control, rel) == [0x5265790] + expected[1:], "other visitor")
print("tag offsets", 8, 45, "fixed differences", diff)
print("accepted trailing bytes", accepted)
register(s, name, "time lock reader", expected, dict(caller=caller, tag=45, control=control, accepted=accepted))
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
