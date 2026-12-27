"""Check the shared error edge from two RawValue serializers."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x5bdbdd0 0x5bdbe07 jne 0x5bdbe20', '0x5bdbf30 0x5bdcb99 je 0x5bdcbb4', 'registered 1 293 275 269']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

shard = Path("research/byte-windows/foundation-rpc-result-drop.json")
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
    ident = f"node115-rpc-result-drop-{s:x}"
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
                         label=f"JSON-RPC cleanup: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and decoder",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


source = here.parent / "RE-001-node115-jsonrpc-raw-value"
objects = (source / "objects.bin").read_bytes()
metadata = (source / "records.json").read_bytes()
check(sha(objects) == "9acfab54ade77538266c7c640aab102ac21d7460f0ebec61d5d28b890566c013", "objects")
check(sha(metadata) == "fde0428f46b5a2d4d03b3f6334026cf1149b49aa336ae700c329ade691bfc306", "records")
previous = json.loads(metadata)
row = previous["helpers"][0]
s = 0x5bdd700
name = row["symbol"]
check("drop_in_place" in name and "RawValue" in name and "error..Error" in name, name)
check(row["start"] == s and row["end"] == ends[s] and row["source_offset"] == 706, row)
body = objects[706:999]
check(sha(body) == row["source_body_sha256"], "object slice")
rel = row["relocations"]
check([r["offset"] for r in rel] == [162, 178, 203, 248, 255, 289], rel)
check(all(r["kind"] == 9 and r["symbol"] == "_rjem_sdallocx" for r in rel[:5]), rel)
check(rel[-1]["symbol"] == "_Unwind_Resume" and rel[-1]["kind"] == 4, rel)
check(any(r["symbol"] == ".text." + name and r["offset"] == 81 for r in previous["records"][1]["relocations"]), "constructor")
slot = 0x64df4a0
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
check(relative[slot] == 0x635de30, "allocator")
lsda = sec[".gcc_except_table"]
at = lsda["offset"] + row["lsda_va"] - lsda["address"]
check(elf[at:at+16].hex() == row["lsda"] == "ffff010a7705cf01007ca90100000000", "LSDA")
for addr in (0x5bda160, 0x5bdbdd0):
    check(any(w["start"] == addr and w["end"] == ends[addr] for w in windows), hex(addr))


def trace(start, site, out, test, branch, dest, drop):
    ops = {i.address: (i.mnemonic, i.op_str) for i in decoder.disasm(data(start), start)}
    check(ops[site-10] == ("lea", "rdi, " + out), "result slot")
    check(ops[site] == ("call", "0x5bda160"), "serialize")
    check(ops[site+5] == ("mov", "rbp, qword ptr " + out), "result word")
    check(ops[test] == ("test", "rbp, rbp"), "test")
    check(ops[test+3] == (branch, hex(dest)), "branch")
    check(ops[drop-5] == ("lea", "rdi, " + out) and ops[drop] == ("call", hex(s)), "cleanup")
    if branch == "jne":
        check(test+5 == drop-5 and dest == drop+5, "zero falls through")
    else:
        check(branch == "je" and dest == drop-5 and ops[drop-7] == ("jmp", hex(drop+5)), "zero taken")
    print(hex(start), hex(site), branch, hex(drop))
    return dict(start=start, end=ends[start], serialize=site, slot=out, test=test, branch=branch,
                destination=dest, cleanup=drop, sha256=sha(data(start)))


calls = [trace(0x5bdbdd0, 0x5bdbe07, "[rsp + 8]", 0x5bdbe16, "jne", 0x5bdbe25, 0x5bdbe20),
         trace(0x5bdbf30, 0x5bdcb99, "[rsp + 0x20]", 0x5bdcba3, "je", 0x5bdcbaf, 0x5bdcbb4)]
funcs = {name: (body, rel)}
register(s, name, "RawValue result", [slot]*5 + [0x63f0a50],
         dict(callers=calls, source=str(source), offset=706, lsda=row["lsda"]))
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
