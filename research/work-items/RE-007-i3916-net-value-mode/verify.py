"""Check caller modes and the immediate use of the result."""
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
shard = Path("research/byte-windows/risk-net-value-mode.json")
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
    return [s + r["offset"] - r["addend"] + struct.unpack_from("<i", body, r["offset"])[0] for r in rel]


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
    ident = f"node115-net-value-mode-{s:x}"
    check(not any(w["start"] < ends[s] and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    check(all(r["width"] == 4 and r["addend"] == (116 if r["offset"] in (58, 358) else -4) and body[r["offset"]:r["offset"]+4] == bytes(4)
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
    selected.append(dict(id=ident, target="node115", component="risk",
                         label=f"Risk: {key}",
                         source_kind="rustc 1.95.0 thin-local unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and destination",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


prior = here.parent / "RE-007-node115-risk-ntl-value-readers"
raw = (prior / "bodies.bin").read_bytes()
meta = (prior / "records.json").read_bytes()
check(sha(raw) == "cae7c3268318ee3b7f6e168ee4dac0aef5416b4aa16d1ac6f50c1f9011291e8b", "archive")
check(sha(meta) == "fe4b0c2083bbbc1b09b2eb4108e5c98b06e043ba0e7b46c74c1d5d1a22c4f9e3", "records")
s = 0x447c3b0
row, = [r for r in json.loads(meta)["records"] if r["start"] == s]
body = raw[670:1280]
check(row["source_offset"] == 670 and sha(body) == row["source_body_sha256"], "section")
name = row["function"]
funcs = {name: (body, row["relocations"])}
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
slot = 0x64e7178
check(relative[slot] == s, "reader")
groups = {
    "positive select": [0x2a841df, 0x2a88725, 0x55810c9, 0x5588a28],
    "negate": [0x2a85d60, 0x558301f, 0x558612f],
    "minimum": [0x2a87754, 0x55849b3, 0x5587ac3],
    "sign branch": [0x2a917f6, 0x5b38c03, 0x5b38dc5, 0x5b3b0f3, 0x5b3b2b5],
    "save": [0x2c64959, 0x55e3870],
}
import bisect
starts = sorted(ends)
matched = {}
cursor = sec[".text"]["offset"]
limit = cursor + sec[".text"]["size"]
while True:
    cursor = elf.find(b"\xff\x15", cursor, limit)
    if cursor < 0:
        break
    pc = cursor-shift
    cursor += 1
    if pc+6 + struct.unpack_from("<i", elf, cursor+1)[0] != slot:
        continue
    start = starts[bisect.bisect_right(starts, pc)-1]
    if pc >= ends[start]:
        continue
    code = list(decoder.disasm(data(start), start))
    for j, ins in enumerate(code):
        if ins.address != pc or ins.mnemonic != "call":
            continue
        check(j > 0 and (code[j-1].mnemonic, code[j-1].op_str) == ("mov", "edx, 4"), pc)
        group, = [k for k, sites in groups.items() if pc in sites]
        after = [(i.mnemonic, i.op_str) for i in code[j+1:j+4]]
        if group == "positive select":
            check(after[1] == ("test", "rax, rax") and after[2][0] == "cmovg", pc)
        elif group == "negate":
            check(after[:2] == [("mov", "rcx, rax"), ("neg", "rcx")], pc)
        elif group == "minimum":
            check(after[:2] == [("movabs", "rcx, 0x8000000000000000"), ("cmp", "rax, rcx")], pc)
        elif group == "sign branch":
            idx = after.index(("test", "rax, rax"))
            check(after[idx+1][0] == "jle", pc)
        else:
            check(after[0] == ("mov", "rbp, rax") and after[1][0] == "lea", pc)
        matched[pc] = dict(caller=start, group=group, after=after)
check(set(matched) == {x for sites in groups.values() for x in sites}, "sites")
callers = {m["caller"] for m in matched.values()}
expected = [0x4716be0, 0x64fda80, 0x64fda80, 0x64e6d20, 0x64e5ae8, 0x47171f0,
            0x4590b8, 0x459010, 0x459360, 0x459360, 0x4590b8, 0x459010, 0x458e50,
            0x64fda80, 0x64fda80, 0x648c498, 0x648c4c0, 0x64df9f0, 0x64765a0, 0x64e4ea8,
            0x648ba50, 0x64e4ea8, 0x7bc44d, 0x6478138, 0x6476588, 0x64df6a0, 0x7db94c,
            0x6493768, 0x6493638, 0x64df6a0]
check([int(r["resolved"], 16) for r in row["relocations"]] == expected, "archive edges")
print("slot", hex(slot), "callers", len(callers), "sites", len(matched), "mode", 4)
print("uses", [len(sites) for sites in groups.values()])
register(s, name, "user net value reader", expected, dict(slot=slot, callers=matched))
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
