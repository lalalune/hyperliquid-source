"""Check the list destructor, guard and direct call pairs."""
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

EXPECTED_OFFLINE_EXACT = ['0x231e880 0x231ef30 3', '0x2956450 0x2959330 3', '0x29fa060 0x29fb190 1', '0x2a129f0 0x2a13dc0 1', 'registered 1 227 199 199']

def offline_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

shard = Path("research/byte-windows/info-api-list-entries.json")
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
    ident = f"node115-list-entries-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="info-api", dependency="rust-alloc",
                         label=f"LinkedList cleanup: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and decoder",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


prior = here.parent / "RE-002-rayon-list-complete"
raw = (prior / "bodies.bin").read_bytes()
meta = (prior / "records.json").read_bytes()
check(sha(raw) == "3f332b4736f154d08881c62872596cac99fc5ca98b3953e3985b0b62ed80e74f", "archive")
check(sha(meta) == "96c99129738881b0f0c23111b3a9cd2e87e293a6328b351b4c827c846c7baee3", "metadata")
root, = [x for x in json.loads(meta)["records"] if x["start"] == 0x229b990 and str(x["variant"]) == "4"]
s = 0x2e4bdc0
row, = [x for x in root["helpers"] if x["start"] == s]
name = row["symbol"]
check(row["source_offset"] == 756 and row["source_length"] == 227, "extent")
body = raw[756:983]
check(sha(body) == row["source_body_sha256"], "archive slice")
check(any(x["offset"] == 226 and x["symbol"] == name for x in root["relocations"]), name)
rel = [dict(x, width=4, destination=int(x["destination"], 16)) for x in row["relocations"]]
check([(x["offset"], x["kind"]) for x in rel] == [
    (34, 9), (117, 4), (185, 9), (201, 9), (209, 4), (217, 4), (223, 9)], rel)
for r, part in zip(rel, ["_rjem_sdallocx", "Entry", "_rjem_sdallocx", "_rjem_sdallocx",
                         "DropGuard", "_Unwind_Resume", "panic_in_cleanup"]):
    check(part in r["symbol"], r)
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
check(relative[0x64df4a0] == 0x635de30 and relative[0x64df4c0] == 0x1680cab, "slots")
check(any(w["start"] == 0x2df1660 and w["end"] == ends[0x2df1660] for w in windows), "guard")
for addr, offset in [(s, 116), (0x2df1660, 100)]:
    ops = {i.address-addr: (i.mnemonic, i.op_str) for i in decoder.disasm(data(addr), addr)}
    check(ops[offset] == ("call", "0x2315b70"), "same slice")
    check(sum(m == "shl" and o == "rax, 4" for m, o in ops.values()) == 2, "shift")
    check(sum(m == "lea" and o == "rsi, [rax + rax*4]" for m, o in ops.values()) == 2, "stride")
    check(sum(m == "mov" and o == "esi, 0x28" for m, o in ops.values()) == 2, "node")

# Search E8 candidates only in text. Decode from each containing FDE
# so an immediate byte cannot be accepted as a call opcode.
import bisect
starts = sorted(ends)
text = sec[".text"]
code = elf[text["offset"]:text["offset"]+text["size"]]
parents = set()
pos = -1
while True:
    pos = code.find(b"\xe8", pos+1)
    if pos < 0 or pos+5 > len(code):
        break
    pc = pos + text["address"]
    if pc+5+struct.unpack_from("<i", code, pos+1)[0] != s:
        continue
    j = bisect.bisect_right(starts, pc)-1
    if j >= 0 and pc < ends[starts[j]]:
        parents.add(starts[j])
calls = {}
for p in sorted(parents):
    instructions = list(decoder.disasm(data(p), p))
    sites = [(op.address, prev.mnemonic, prev.op_str)
             for prev, op in zip(instructions, instructions[1:])
             if op.mnemonic == "call" and op.op_str == hex(s)]
    if sites:
        calls[hex(p)] = sites
check(len(calls) == 10 and sum(map(len, calls.values())) == 19, calls)
for a, b in [(0x231e880, 0x231ef30), (0x2956450, 0x2959330),
             (0x29fa060, 0x29fb190), (0x2a129f0, 0x2a13dc0)]:
    def shape(base):
        return [(pc-base, m, op) for pc, m, op in calls[hex(base)]]
    check(shape(a) == shape(b), (a, b))
    print(hex(a), hex(b), len(shape(a)))
funcs = {name: (body, rel)}
register(s, name, "80-byte element vectors", [0x64df4a0, 0x2315b70, 0x64df4a0, 0x64df4a0,
         0x2df1660, 0x63f0a50, 0x64df4c0], dict(callers=calls, source=str(prior), offset=756))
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
