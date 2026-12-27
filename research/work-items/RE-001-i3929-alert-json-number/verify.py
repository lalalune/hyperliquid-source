"""Check the alert configuration key and the decimal writer."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['bucket_limit_mult_threshold 27 0x7e1c4f', 'reserve 11 decimal 0x4779320 copy 0x4778046', 'registered 1 1241 1170 1145']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

shard = Path("research/byte-windows/foundation-alert-json-number.json")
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
    ident = f"node115-alert-json-number-{s:x}"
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
                         label=f"JSON numeric member: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and destination",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


prior = here.parent / "RE-012-i3911-alert-save"
meta = (prior / "member.json").read_bytes()
check(sha(meta) == "b493700d23be058c28f52b7043c063fa38a841ba02af893846f200a3113a6fa4", "member")
packet = json.loads(meta)
row = packet["chain"][1]
s = 0x4777cc0
name = row["symbol"]
body = bytes.fromhex(row["source_hex"])
check(row["start"] == s and sha(body) == row["source_body_sha256"], name)
check(len(bytes.fromhex(packet["scalar"]["source_hex"])) == 1618 != ends[s]-s, "alternate")
rel = [dict(r, width=4) for r in row["relocations"]]
funcs = {name: (body, rel)}
reserve, decimal = 0x4787e90, 0x4779320
for addr in (0x4783f20, reserve, decimal):
    check(any(w["start"] == addr and w["end"] == ends[addr] for w in windows), addr)
ins = {i.address: i for start in (0x4783f20, s) for i in decoder.disasm(data(start), start)}
key = b"bucket_limit_mult_threshold"
load = ins[0x4783f74]
check(load.mnemonic == "lea" and load.op_str.startswith("rsi, [rip"), "key")
literal = load.address + load.size + load.disp
ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
check(elf[literal+ro:literal+ro+len(key)] == key, key)
flow = [
    (0x4783f3c, "mov", "rbx, rdi"),
    (0x4783f7e, "mov", f"edx, {len(key):#x}"),
    (0x4783f83, "mov", "rcx, rbx"),
    (0x4783f86, "call", hex(s)),
    (0x4777cea, "mov", "qword ptr [rsp + 0x18], rcx"),
    (0x4777fde, "mov", "rax, qword ptr [rsp + 0x18]"),
    (0x4777fe3, "mov", "rdi, qword ptr [rax]"),
    (0x4778002, "mov", "word ptr [rax + rsi], 0x203a"),
    (0x4778014, "lea", "rsi, [rsp + 0x20]"),
    (0x4778019, "call", hex(decimal)),
    (0x477801e, "mov", "r14, rdx"),
    (0x4778040, "mov", "rsi, rax"),
    (0x4778043, "mov", "rdx, r14"),
    (0x477804c, "add", "r15, r14"),
    (0x477804f, "mov", "qword ptr [rbx + 0x10], r15"),
]
for pc, op, args in flow:
    check((ins[pc].mnemonic, ins[pc].op_str) == (op, args), pc)
copy = ins[0x4778046]
check(copy.mnemonic == "call" and copy.address+copy.size+copy.disp == 0x64df508, "copy")
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
esc, digits = 0x64e13d8, 0x64e13e0
table = bytearray(256)
table[:32] = b"u"*32
for c, code in zip([8, 9, 10, 12, 13, 34, 92], b'btnfr"\\', strict=True):
    table[c] = code
for slot, value in [(esc, table), (digits, b"0123456789abcdef")]:
    pos = relative[slot]+ro
    check(elf[pos:pos+len(value)] == value, slot)
mem = 0x64df508
expected = [mem, reserve, esc, digits, mem, esc, digits, reserve, reserve, digits, reserve,
            mem, decimal, mem, 0x7e178d, 0x6496cc0, 0x64df730] + [reserve]*7
check([x["destination"] for x in packet["bindings"]] == expected, "bindings")
print(key.decode(), len(key), hex(literal))
print("reserve", expected.count(reserve), "decimal", hex(decimal), "copy", hex(copy.address))
register(s, name, key.decode(), expected, dict(literal=literal, flow=flow, copy=copy.address,
         escape=relative[esc], digits=relative[digits], rejected_extent=1618))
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
