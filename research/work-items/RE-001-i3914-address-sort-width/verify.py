"""Verify the address stride across the small and large sorting paths."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['sort cutoff 21 0x53e5830 0x152d5e0', 'stride 20 leaf 232 control 421', 'registered 1 412 379 376']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

shard = Path("research/byte-windows/l1-shared-address-sort-width.json")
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
    ident = f"node115-address-sort-width-{s:x}"
    check(not any(w["start"] < ends[s] and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    check(all(r["width"] == 4 and r["addend"] == (161244 if r["offset"] == 318 else -4)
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
    selected.append(dict(id=ident, target="node115", component="l1-shared", dependency="rust-alloc",
                         label=f"Rust allocation: {key}",
                         source_kind="rustc 1.95.0 linked Rust section with recorded RELA fields",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked dispatch and destinations",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


prior = here.parent / "RE-001-round-5348cf0"
meta = (prior / "census.json").read_bytes()
check(sha(meta) == "303500ccf282587081ee652ecefd11dd596113f1c53aa02e31805e0bbfbb55b7", "census")
packet = json.loads(meta)
row, = packet["records"]
s = 0x5348cf0
name = row["symbol"]
body = bytes.fromhex(row["compiled_hex"])
check(row["start"] == s and sha(body) == row["source_body_sha256"], "section")
check(len(bytes.fromhex(packet["baseline"]["compiled_hex"])) == 421 != len(body), "control")
rel = [dict(offset=r["offset"], width=r["width"], kind=r["type"], addend=r["addend"], symbol=r["symbol"])
       for r in row["relocations"]]
check(slots(body, 0x5ab00, rel) == [r["linked"] for r in row["relocations"]], "compiled edges")
funcs = {name: (body, rel)}
small, large = 0x53e5830, 0x152d5e0
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
check(relative[0x64e0e68] == large, "large sort")
ops = {i.address: (i.mnemonic, i.op_str) for addr in (s, small, large)
       for i in decoder.disasm(data(addr), addr)}
for pc, op, arg in [
        (0x5348d44, "test", "r15, r15"), (0x5348d47, "je", "0x5348de4"),
        (0x5348d52, "cmp", "r15, 1"), (0x5348d56, "jne", "0x5348e21"),
        (0x5348e21, "cmp", "r15, 0x15"), (0x5348e25, "jae", "0x5348e49"),
        (0x5348e2d, "call", hex(small)), (0x5348e32, "jmp", "0x5348d5c"),
        (0x5348e5a, "jmp", "0x5348d5c"), (0x5348d61, "mov", "edi, 0xe8"),
        (0x5348d75, "lea", "rcx, [r15 + r15*4]"), (0x5348d79, "lea", "rcx, [r14 + rcx*4]"),
        (0x53e588e, "add", "r12, -0x14"), (0x53e589d, "mov", "edx, 0x14"),
        (0x53e58da, "mov", "edx, 0x14"), (0x53e58e8, "add", "r13, 0x14"),
        (0x152d636, "mov", "ecx, 0x14")]:
    check(ops[pc] == (op, arg), pc)
for pc, reg in [(0x5348e02, "rax"), (0x5348e71, "r12")]:
    check(ops[pc] == ("shl", f"{reg}, 2"), pc)
    check(ops[pc+4] == ("lea", f"rsi, [{reg} + {reg}*4]"), pc)
expected = [0x5b70020, 0x64df480, 0x4cacd70, 0x64df4a0, small, 0x64df490,
            0x64e0e68, 0x64df4a0, 0x63f0a50]
check([r["target"] for r in row["relocations"]] == expected, "targets")
print("sort cutoff", 21, hex(small), hex(large))
print("stride", 20, "leaf", 232, "control", 421)
register(s, name, "address collector", expected, dict(linked=0x5ab00, small=small, large=large,
         linked_edges=slots(body, 0x5ab00, rel), cutoff=21, stride=20))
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
