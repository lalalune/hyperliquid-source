"""Check both broadcaster branches against the downstream widths."""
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
shard = Path("research/byte-windows/action-wire-broadcaster-widths.json")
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
    out = []
    for r in rel:
        if not 0 <= r["offset"] <= len(body) - 4:
            raise ValueError("slot offset out of body: %r" % (r["offset"],))
        out.append(s + r["offset"] + 4 + struct.unpack_from("<i", body, r["offset"])[0])
    return out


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
    ident = f"node115-broadcaster-widths-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="action-wire",
                         label=f"Action wire: {key}",
                         source_kind="rustc 1.95.0 unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and destination",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


prior = here.parent / "RE-005-node115-delayed-action-wire/broadcaster-variant-placement"
meta = (prior / "result.json").read_bytes()
log = (prior / "tests.log").read_bytes()
check(sha(meta) == "0a6ed29db4ec1f950267430b0b96829b9f0827d906da72a75c2d1c26e76de986", "results")
check(sha(log) == "e3956a8a0377c5852d8f1042f468a7f762ff052553dda5b55f3b1f9a8fcb0dc0", "log")
row = json.loads(meta)
check(sha((prior / "variant.rs").read_bytes()) == row["source_sha256"], "variant")
s = 0x22ec540
body = bytes.fromhex(row["object_hex"])
rel = []
lines = log.decode().split("Relocation section '.rela.text.variant'")[1].splitlines()
for line in lines[2:11]:
    off, info, kind, value, symbol, sign, addend = line.split()
    code = {"R_X86_64_PLT32": 4, "R_X86_64_PC32": 2}[kind]
    check(int(info, 16) & 0xffffffff == code and sign == "-" and addend == "4", info)
    rel.append(dict(offset=int(off, 16), width=4, kind=code, symbol=symbol, addend=-4))
funcs = {"variant": (body, rel)}
outer, begin, key, addr, evm = 0x282f570, 0x25e7670, 0x25e8750, 0x2277b70, 0x298c640
for start in (outer, begin, key, addr, evm):
    check(any(w["start"] == start and w["end"] == ends[start] for w in windows), start)
ops = {i.address: (i.mnemonic, i.op_str) for start in (outer, s, addr, evm)
       for i in decoder.disasm(data(start), start)}
for pc, op, args in [
        (0x282f5ac, "jmp", hex(s)), (0x22ec54f, "lea", "r15, [rsi + 1]"),
        (0x22ec553, "cmp", "byte ptr [rsi], 1"), (0x22ec556, "jne", "0x22ec5a8"),
        (0x22ec59e, "mov", "r8, r15"), (0x22ec5a1, "call", hex(addr)),
        (0x22ec5df, "mov", "rsi, r15"), (0x22ec5e5, "call", hex(evm)),
        (0x2277bc5, "mov", "ecx, 0x14"), (0x2277c1e, "mov", "ecx, 0x14"),
        (0x298c6f7, "mov", "edx, 0x20"), (0x298c72f, "mov", "esi, 0x20")]:
    check(ops[pc] == (op, args), pc)
for bias in (0, 80):
    for pc, op, arg in [(0x22ec563, "call", hex(begin)), (0x22ec570, "jne", "0x22ec5ec"),
                        (0x22ec581, "call", hex(key)), (0x22ec58a, "jne", "0x22ec608")]:
        check(ops[pc+bias] == (op, arg), pc)
ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
for ptr, value in [(0x5eac0d, b"Broadcaster"), (0x5ed201, b"Address"), (0x5eac0a, b"Evm")]:
    check(elf[ro+ptr:ro+ptr+len(value)] == value, ptr)
expected = [begin, 0x5eac0d, key, 0x5ed201, addr, begin, 0x5eac0a, key, evm]
print("tag 1", hex(addr), 20, "tag 0", hex(evm), 32)
print("failures", hex(0x22ec5ec), hex(0x22ec608))
register(s, "variant", "borrowed broadcaster", expected,
         dict(tail=0x282f5ac, argument_offset=1, widths=[20, 32], failures=[0x22ec5ec, 0x22ec608]))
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
