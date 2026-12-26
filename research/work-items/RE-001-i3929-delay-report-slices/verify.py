"""Check slice endpoint handoff and wrapped sequence length."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['two slices 4225 width 48 second field 24', 'payload 0x4771750 reserve 14', 'registered 1 2988 2892 2888']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

shard = Path("research/byte-windows/foundation-delay-report-slices.json")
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
    ident = f"node115-delay-report-slices-{s:x}"
    check(not any(w["start"] < ends[s] and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    check(all(r["width"] == 4 and r["addend"] == -4
              for r in rel), rel)
    check(slots(dst, s, rel) == expected, key)
    check(row["source_va"] == 0x53ce0 and slots(body, 0x53ce0, rel) == [x["source"] for x in row["bindings"]], "source edges")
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
                         label=f"Serde collect_seq: {key}",
                         source_kind="rustc 1.95.0 ThinLTO linked report section with recorded relocations",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and destination",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


prior = here.parent / "RE-012-i3911-writer-drain/unified"
meta = (prior / "records.json").read_bytes()
check(sha(meta) == "8496e6dbe4f23854aaf77ba8b69c78f05d53273329f52da80ece49371e9af493", "report")
row = json.loads(meta)["family"]["sequence"]
s = 0x4776230
name = row["symbol"]
body = bytes.fromhex(row["source_hex"])
check(row["start"] == s and sha(body) == row["source_body_sha256"], "sequence")
funcs = {name: (body, [dict(r, width=4) for r in row["relocations"]])}
frame, payload, text, grow = 0x47744e0, 0x4771750, 0x4778320, 0x4787e90
for addr in (frame, payload, text, grow):
    check(any(w["start"] == addr and w["end"] == ends[addr] for w in windows), addr)
ops = {i.address: (i.mnemonic, i.op_str) for addr in (frame, s)
       for i in decoder.disasm(data(addr), addr)}
for pc, dst, src in [(0x47745d4, "rsi", "rdx"), (0x47745df, "rax", "rax"), (0x47745ea, "rdx", "rdi")]:
    check(ops[pc] == ("lea", f"{dst}, [{src} + {src}*2]"), pc)
    check(ops[pc+4] == ("shl", f"{dst}, 4") and ops[pc+8] == ("add", f"{dst}, rcx"), pc)
pairs = [(0x4774600, 0x28, "rsi", 0x4776241, "r15"), (0x4774605, 0x30, "rax", 0x4776245, "r13"),
         (0x477460a, 0x38, "rcx", 0x4776249, "r12"), (0x477460f, 0x40, "rdx", 0x477624d, "rax")]
for store, offset, src, load, dst in pairs:
    check(ops[store] == ("mov", f"qword ptr [rsp + {offset:#x}], {src}"), store)
    field = offset-32
    arg = "8" if field == 8 else hex(field)
    check(ops[load] == ("mov", f"{dst}, qword ptr [rsi + {arg}]"), load)
inverse = 0xaaaaaaaaaaaaaaab
for pc, op, args in [
        (0x47745f5, "mov", "r8d, 2"), (0x47745fb, "mov", "qword ptr [rsp + 0x20], r8"),
        (0x477462f, "lea", "rsi, [rsp + 0x20]"), (0x4774634, "call", hex(s)),
        (0x477625d, "cmp", "rbx, 2"), (0x4776266, "sub", "rax, r15"),
        (0x4776269, "shr", "rax, 4"), (0x477626d, "movabs", f"rcx, {inverse:#x}"),
        (0x4776277, "imul", "rax, rcx"), (0x4776280, "sub", "rbp, r12"),
        (0x4776283, "shr", "rbp, 4"), (0x4776287, "imul", "rbp, rcx"),
        (0x477628b, "add", "rbp, rax"), (0x4776656, "call", hex(payload))]:
    check(ops[pc] == (op, args), pc)
for pc, reg in [(0x47762eb, "rax"), (0x4776350, "rcx")]:
    check(ops[pc] == ("lea", "rbp, [r15 + 0x30]"), pc)
    check(ops[pc+4] == ("lea", f"{reg}, [r15 + 0x18]"), pc)


def recover(span):
    return ((span >> 4)*inverse) % (1 << 64)


for left in range(65):
    for right in range(65):
        check(recover(48*left)+recover(48*right) == left+right, (left, right))
check(recover(24) != 1 and recover(96) != 1, "stride alternatives")
panic = [0x64963e0, 0x64df830]*3 + [0x64963b0, 0x64df830]
expected = [text, payload, text] + [grow]*14 + panic
check([x["target"] for x in row["bindings"]] == expected, "fields")
print("two slices", 65**2, "width", 48, "second field", 24)
print("payload", hex(payload), "reserve", expected.count(grow))
register(s, name, "delay report sequence", expected, dict(fields=pairs, inverse=inverse, step=48))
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
