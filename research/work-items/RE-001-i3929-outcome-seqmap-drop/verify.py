"""Check bucket arithmetic, eight callers and both element release paths."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['sites 8 bucket counts 31 element step 192', 'drain 0x23248a0 cleanup 0x1893e40', 'registered 1 168 139 136']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

shard = Path("research/byte-windows/foundation-outcome-seqmap-drop.json")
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
    ident = f"node115-outcome-seqmap-drop-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-core",
                         label=f"SeqMap cleanup: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and destination",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


prior = here.parent / "RE-001-node115-l1-history-asset/exchange"
meta = (prior / "comparison.json").read_bytes()
check(sha(meta) == "47a31acf698ca961c4e3609c87fc6a3e52451dba418456f22cc18550f823d2c5", "history")
s = 0x18903b0
row = json.loads(meta)["helpers"][hex(s)]
name = row["symbol"]
body = bytes.fromhex(row["source_hex"])
check(row["start"] == s and sha(body) == row["source_body_sha256"], "section")
rel = [dict(offset=r["offset"], width=r["width"], kind=r["type"], addend=r["addend"],
            symbol=r["symbol"]) for r in row["relocations"]]
funcs = {name: (body, rel)}
sites = [(0x17fbf60, 0x17fc1a9, 8), (0x1872fd0, 0x18738bd, 0x170),
         (0x18d5760, 0x18d814d, 0x50), (0x18d5760, 0x18d8219, 0x1d8),
         (0x18d5760, 0x18d840f, 0x350), (0x18e6ae0, 0x18e6f22, 8),
         (0x18e6ae0, 0x18e72d9, 8), (0x18e6ae0, 0x18e743f, 8)]
for start in sorted({p[0] for p in sites}):
    decoded = list(decoder.disasm(data(start), start))
    actual = [(i.address, decoded[j-1].mnemonic, decoded[j-1].op_str)
              for j, i in enumerate(decoded) if i.mnemonic == "call" and i.op_str == hex(s)]
    check(actual == [(pc, "lea", "rdi, [rsp + 8]" if off == 8 else f"rdi, [rsp + {off:#x}]")
                     for base, pc, off in sites if base == start], start)
vec, cleanup = 0x23248a0, 0x1893e40
for addr in (vec, cleanup):
    check(any(w["start"] == addr and w["end"] == ends[addr] for w in windows), addr)
ops = {i.address: i for addr in (s, vec, cleanup) for i in decoder.disasm(data(addr), addr)}
for pc, op, args in [(0x18903cc, "lea", "rax, [rsi*8 + 0x17]"),
                     (0x18903d4, "and", "rax, 0xfffffffffffffff0"),
                     (0x18903db, "add", "rsi, 0x11"),
                     (0x23248d0, "add", "r14, 0xc0"),
                     (0x18903fd, "call", hex(vec)), (0x1893e44, "call", hex(vec)),
                     (0x189044b, "call", hex(cleanup))]:
    check((ops[pc].mnemonic, ops[pc].op_str) == (op, args), pc)
for pc, tail in [(0x189040e, 0x189041f), (0x1893e55, 0x1893e60)]:
    check(ops[pc].mnemonic == "shl" and ops[pc].op_str == "rax, 6", pc)
    check(ops[pc+4].mnemonic == "lea" and ops[pc+4].op_str == "rsi, [rax + rax*2]", pc)
    i = ops[tail]
    check(i.mnemonic == "jmp" and i.address+i.size+i.disp == 0x64df4a0, tail)
for n in range(1, 32):
    count = 1 << n
    mask = count - 1
    check(((mask*8+23) & ~15) + mask + 17 == count*9 + 16, n)
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
base = sec[".data.rel.ro"]["offset"] - sec[".data.rel.ro"]["address"]
for loc, line, column in [(0x64459b0, 2489, 9), (0x6445938, 169, 43)]:
    check(relative[loc] == 0x43b901, loc)
    check(struct.unpack_from("<QQII", elf, base+loc) == (0, 69, line, column), loc)
expected = [0x64df4a0, vec, 0x64df4a0, 0x64459b0, 0x6445938, 0x64df520, cleanup, 0x63f0a50]
print("sites", len(sites), "bucket counts", 31, "element step", 192)
print("drain", hex(vec), "cleanup", hex(cleanup))
register(s, name, "outcome history", expected, dict(sites=sites, step=192, cleanup=cleanup))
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
