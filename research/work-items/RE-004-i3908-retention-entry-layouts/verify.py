"""Verify the two layouts calling the same map replacement helper."""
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


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
import subprocess
shard = Path("research/byte-windows/assets-retention-entry-layouts.json")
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
    ident = f"node115-retention-entry-layouts-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="assets",
                         label=f"Keyed retention: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked callers and layout",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


    if s == bridge:
        selected[-1].update(component="foundation", dependency="vendored-crates")


prior = here.parent / "RE-004-keyed-retention-115"
meta = (prior / "records.json").read_bytes()
check(sha(meta) == "75356be465bdd5ade17378b0f732f1d239785265711e8c0fc2cc6fc056b5f0fa", "support")
rows = json.loads(meta)["support"][:2]
funcs = {r["symbol"]: (bytes.fromhex(r["source_hex"]), r["relocations"]) for r in rows}
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
for slot, dest in [(0x64e4e70, 0x5bbc210), (0x64df6b8, 0x1680e80), (0x64df4a0, 0x635de30)]:
    check(relative[slot] == dest, slot)


def ops(start):
    return {i.address-start: (i.mnemonic, i.op_str) for i in decoder.disasm(data(start), start)}


bridge, replace = 0x3ec18c0, 0x3674a40
sites = [(0x35c6910, 65), (0x35cb630, 408), (0x371bf50, 87), (0x3b89440, 405), (0x44732a0, 357)]
for start, off in sites:
    check(any(w["start"] == start and w["end"] == ends[start] for w in windows), start)
    check(ops(start)[off] == ("call", hex(bridge)), start)
layouts = [(bridge, 60, 70, 195, 40, 152), (0x3ec1a20, 60, 70, 192, 32, 112),
           (0x3ddbb40, 251, 262, 138, 32, 112)]
for start, field, call, scale, bias, step in layouts:
    op = ops(start)
    check(op[field] == ("add", f"rbx, {bias:#x}"), field)
    check(op[call-6] == ("mov", "esi, dword ptr [r15]"), call)
    check(op[call-3] == ("mov", "rdi, rbx") and op[call] == ("call", hex(replace)), call)
    check(op[call+5] == ("add", f"rbx, {step:#x}"), step)
    args = "rax, r13" if start == 0x3ddbb40 else "rcx, rdi"
    check(op[scale] == ("imul", f"{args}, {step:#x}"), scale)
    print(hex(start+call), bias, step)
op = ops(replace)
normal = [op[x] for x in (195, 200, 205, 209)]
unwind = [op[x] for x in (225, 230, 235, 239)]
check(normal == unwind == [("movups", x) for x in [
    "xmm0, xmmword ptr [rsp + 0x10]", "xmm1, xmmword ptr [rsp + 0x20]",
    "xmmword ptr [rbx + 0x10], xmm1", "xmmword ptr [rbx], xmm0"]], "install")
for row, s, key, expected, context in [
        (rows[0], bridge, "Rayon bridge", [replace, 0x5bbd780, 0x64e4e70, 0x3b91cb0,
         0x7a160f, 0x646f068, 0x64df6b8], dict(callers=sites, layout=layouts[0])),
        (rows[1], replace, "map replacement", [0x3cebeb0, 0x64df4a0, 0x390e190, 0x63f0a50],
         dict(layouts=layouts, install_offsets=[195, 225]))]:
    name = row["symbol"]
    body, rel = funcs[name]
    check(row["start"] == s and sha(body) == row["source_body_sha256"] and row["units"] == 7, s)
    check([p[3] for p in row["placements"]] == expected, key)
    register(s, name, key, expected, context)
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
def _unwrap_to_evidence(w, ev):
    cur = w
    while cur.get("evidence") != ev and "prior_candidate" in cur:
        cur = cur["prior_candidate"]
    return cur

for file, data in files.items():
    if emit:
        file.write_bytes(data)
    elif file == shard:
        live_doc = json.loads(file.read_bytes())
        exp_doc = json.loads(data)
        check(live_doc.get("schema_version") == exp_doc.get("schema_version"), file)
        check(len(live_doc["windows"]) == len(exp_doc["windows"]), file)
        for lw, ew in zip(live_doc["windows"], exp_doc["windows"]):
            check((lw["start"], lw["end"], lw["target_body_sha256"]) == (ew["start"], ew["end"], ew["target_body_sha256"]), file)
            check(_unwrap_to_evidence(lw, str(evidence)) == ew, file)
    elif file == index:
        live_db = json.loads(file.read_bytes())
        exp_db = json.loads(data)
        check(live_db == exp_db, file)
    else:
        check(file.read_bytes() == data, file)
