"""Check constructor size and payload against drop and type access."""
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
shard = Path("research/byte-windows/transport-decompress-error-layout.json")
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
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n").encode()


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
    ident = f"node115-i3911-lz4-anyhow-construct-decompress-err-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="transport", dependency="vendored-crates",
                         label=f"Transport error: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and destination",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


prior = here.parent / "RE-012-i3911-lz4-error-and-limited-display"
raw = (prior / "bodies.bin").read_bytes()
meta = (prior / "records.json").read_bytes()
check(sha(raw) == "9fc1a75576b8ef16f54dea6916399e0f133a18dc317c9ef79ae961dbb86debaa", "archive")
check(sha(meta) == "95370014c102a2e54b7728c18485fbe3e72a1f375137f680c57d2884f092e244", "records")
s = 0x4775d40
row, = [r for r in json.loads(meta)["records"] if r["start"] == s]
name = row["source_symbol"]
body = raw[1112:1288]
check(row["source_offset"] == 1112 and sha(body) == row["source_body_sha256"], "unplaced")
funcs = {name: (body, [dict(r, width=4) for r in row["relocations"]])}
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
table = 0x6496b38
drop, field = relative[table], relative[table+24]
check((drop, field) == (0x477a940, 0x4775b10), "table")
for start in (drop, field, 0x4775f10, 0x47795c0):
    check(any(w["start"] == start and w["end"] == ends[start] for w in windows), start)
ops = {i.address: i for start in (s, drop, field, 0x4775f10) for i in decoder.disasm(data(start), start)}
for pc, op, args in [
        (0x4775f2e, "call", hex(s)),
        (0x4775d6d, "movups", "xmmword ptr [rsp + 0x38], xmm0"),
        (0x4775d76, "mov", "qword ptr [rsp + 0x48], rax"),
        (0x4775b20, "lea", "rdx, [rdi + 0x38]"),
        (0x4775d7b, "mov", "edi, 0x50"),
        (0x4775dc1, "mov", "esi, 0x50"),
        (0x477a956, "mov", "esi, 0x50"),
        (0x477a970, "mov", "esi, 0x50"),
        (0x477a947, "cmp", "dword ptr [rdi + 8], 2"),
        (0x4775dd1, "cmp", "dword ptr [rsp + 8], 2"),
        (0x477a94d, "lea", "rdi, [rbx + 0x10]"),
        (0x4775dd8, "lea", "rdi, [rsp + 0x10]"),
        (0x477a951, "call", "0x47795c0"),
        (0x4775ddd, "call", "0x47795c0")]:
    check((ops[pc].mnemonic, ops[pc].op_str) == (op, args), pc)
for pc, op in [(0x477a967, "jmp"), (0x477a97a, "call")]:
    i = ops[pc]
    check(i.mnemonic == op and pc+i.size+i.disp == 0x64df4a0, pc)
for addr, dest in [(0x64df480, 0x6355830), (0x64df490, 0x141e251),
                   (0x64df4a0, 0x635de30), (0x64df4c0, 0x1680cab)]:
    check(relative[addr] == dest, addr)
expected = [table, 0x64df480, 0x64df490, 0x47795c0, 0x63f0a50, 0x64df4c0]
print("drop", hex(drop), "field", hex(field), "payload", 56, 24)
print("release", 80, hex(0x477a967), hex(0x477a97a))
register(s, name, "DecompressError", expected, dict(drop=drop, field=field, payload=56, size=80))
check(selected[0]["id"] == row["id"], "original candidate")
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
