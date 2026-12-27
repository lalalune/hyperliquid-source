"""Bind the Result tag and both payload argument paths."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['tag offsets [32, 88]', 'wrong tag displacement [10]', 'registered 1 691 632 631']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

shard = Path("research/byte-windows/foundation-result-argument-offsets.json")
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
    ident = f"node115-result-argument-offsets-{s:x}"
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
                         label=f"Clocked Result: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and destination",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


base = here.parent
first = (base / "RE-001-node115-clocked-writers/result.json").read_bytes()
second = (base / "RE-001-node115-consensus-error-fields/comparison.json").read_bytes()
check(sha(first) == "932f5870e0bb03063e8d1f8fd092073233f1a516b18f9891a82530eb6e5d0567", "clocked")
check(sha(second) == "ea23f3f84cdda2df382497a532aedbb6c1962a3eeb6c73dccd21042a562c4967", "consensus")
r, other = json.loads(first), json.loads(second)["records"][0]
s = 0x59f6ce0
name = r["symbol"]
check(r["start"] == other["start"] == s and name != other["symbol"], "instances")
body = bytes.fromhex(r["source"])
check(body == bytes.fromhex(other["source_hex"]), "compiler bodies")
rel = [dict(x, width=4) for x in r["fields"]]
funcs = {name: (body, rel)}
expected = [0x93a179, 0x50a3510, 0x5a72eb0, 0x93a177, 0x50a3510, 0x4faea70] + [0x5963a10]*9
check([(x["offset"], x["type"], x["addend"], x["destination"]) for x in rel] ==
      [(x["offset"], x["kind"], x["addend"], x["destination"]) for x in other["fields"]], "fields")
check([x["destination"] for x in rel] == expected, "bindings")
ops = {i.address: (i.mnemonic, i.op_str) for p in (s, 0x50e8120, 0x50e8540)
       for i in decoder.disasm(data(p), p)}
sites = []
for p, load, add, site, delta, success in [
        (0x50e8120, 0x50e8196, 0x50e8288, 0x50e8292, 24, 0x50e8307),
        (0x50e8540, 0x50e85b9, 0x50e8759, 0x50e8765, 80, 0x50e87da)]:
    check(ops[p+14] == ("mov", "r15, rdx") and ops[load] == ("mov", "r15, qword ptr [r15 + 0x10]"), p)
    check(ops[add] == ("add", f"r15, {delta:#x}") and ops[site-3] == ("mov", "rdi, r15"), delta)
    check(ops[site] == ("call", hex(s)) and ops[site+8] == ("test", "rax, rax"), site)
    check(ops[site+11] == ("je", hex(success)), success)
    sites.append(dict(parent=p, call=site, offset=delta, tag=delta+8, success=success))
for pc, mnemonic, args in [
        (s+8, "cmp", "byte ptr [rdi + 8], 2"), (s+12, "jne", "0x59f6d9c"),
        (0x59f6cf2, "mov", "r14, qword ptr [rdi]"), (0x59f6d82, "mov", "rdi, r14"),
        (0x59f6d88, "call", "0x5a72eb0"), (0x59f6d8d, "test", "rax, rax"),
        (0x59f6d90, "je", "0x59f6e40"), (0x59f6da6, "mov", "r15, rdi"),
        (0x59f6e1d, "mov", "rdi, r15"), (0x59f6e32, "call", "0x4faea70"),
        (0x59f6e37, "test", "rax, rax"), (0x59f6e3a, "jne", "0x59f6d96"),
        (0x59f6e54, "mov", "byte ptr [rax + rsi], 0x7d")]:
    check(ops[pc] == (mnemonic, args), pc)
ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
check(elf[ro+0x93a177:ro+0x93a17c] == b"OkErr", "keys")
bad = compare(bytes.fromhex(r["negative"]), data(s), rel)
check(bad["non_relocation_difference_offsets"] == [10], "tag change")
print("tag offsets", [x["tag"] for x in sites])
print("wrong tag displacement", bad["non_relocation_difference_offsets"])
register(s, name, "Result at +24 and +80", expected, dict(sites=sites, second_symbol=other["symbol"]))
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
