"""Check optional counter addresses and both serializer exits."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['fields [(48, 56), (64, 72)]', 'mismatched edges [103, 183, 248, 255, 299, 338, 377, 425, 467]', 'registered 1 483 445 443']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

shard = Path("research/byte-windows/foundation-bucket-option-writer.json")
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
    ident = f"node115-bucket-option-writer-{s:x}"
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
                         label=f"JSON field: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and destination",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


prior = here.parent / "RE-001-node115-latency-buckets"
meta = (prior / "comparison.json").read_bytes()
check(sha(meta) == "ec12c9c73efc400ddd6924d26d94df21d3548e4c030378d123e92f86569d01ff", "latency")
s = 0x159bf00
row, = [r for r in json.loads(meta)["records"] if r["start"] == s]
name = row["symbol"]
body = bytes.fromhex(row["source"])
rel = [dict(r, width=4) for r in row["fields"]]
funcs = {name: (body, rel)}
outer, decimal = 0x1548f40, 0x1599300
for addr in (outer, decimal):
    check(any(w["start"] == addr and w["end"] == ends[addr] for w in windows), addr)
ops = {i.address: i for start in (outer, s) for i in decoder.disasm(data(start), start)}
ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
observed = []
for site, key, offset in [(0x15491ed, "bucket_n", 48), (0x1549217, "bucket_n_orig", 64)]:
    check(ops[site].mnemonic == "call" and ops[site].op_str == hex(s), site)
    check(ops[site-21].op_str == f"rcx, [rbx + {offset:#x}]", offset)
    load = ops[site-17]
    check(load.mnemonic == "lea" and load.op_str.startswith("rsi, [rip"), key)
    ptr = load.address+load.size+load.disp
    check(elf[ro+ptr:ro+ptr+len(key)] == key.encode(), ptr)
    check(ops[site-5].mnemonic == "mov" and ops[site-5].operands[1].imm == len(key), key)
    check(ops[site+5].op_str == "rax, rax" and ops[site+8].op_str == "0x154927f", "error")
    observed.append(dict(site=site, key=key, tag=offset, value=offset+8))
check(ops[0x15491fb].op_str == "byte ptr [rsp + 8], 0" and ops[0x1549200].op_str == "0x1549267", "state")
for pc, op, args in [
        (0x159bf14, "mov", "rbx, rcx"), (0x159bf87, "mov", "r14, qword ptr [rbx]"),
        (0x159bf8a, "mov", "rsi, qword ptr [rbx + 8]"), (0x159bfb0, "cmp", "r14, 1"),
        (0x159bfb4, "jne", "0x159bfbd"), (0x159bfb6, "call", hex(decimal)),
        (0x159bfbb, "jmp", "0x159bfe4"), (0x159bfc7, "cmp", "rax, 3"),
        (0x159bfcb, "jbe", "0x159c0bf"), (0x159bfdc, "add", "rsi, 4")]:
    check((ops[pc].mnemonic, ops[pc].op_str) == (op, args), pc)
check(ops[0x159bfd5].operands[1].imm.to_bytes(4, "little") == b"null", "literal")
expected = [0x159cbe0, decimal, 0x468998, 0x6400190, 0x64df730] + [0x14cac50]*5
other = 0x2ec8740
check(compare(body, data(other), rel)["relocation_qualified"], "same shape")
different = [r["offset"] for r, a, b in zip(rel, expected, slots(data(other), other, rel)) if a != b]
check(len(different) == 9, "cross-binding")
print("fields", [(x["tag"], x["value"]) for x in observed])
print("mismatched edges", different)
register(s, name, "optional bucket counts", expected, dict(fields=observed, different=different))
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
