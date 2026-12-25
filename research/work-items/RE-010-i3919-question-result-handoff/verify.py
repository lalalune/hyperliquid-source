"""Verify the 120-byte question payload handoff in three wrappers."""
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
shard = Path("research/byte-windows/exchange-question-result-handoff.json")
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
    ident = f"node115-question-result-handoff-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="exchange",
                         label=f"Question: {key}",
                         source_kind="rustc 1.95.0 unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and destination",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


pairs = [(0x2c5d0f0, 0x2c5d14a, 0x2c5d28b, 0xb0),
         (0x55d6ab0, 0x55d6b06, 0x55d6c38, 0x80),
         (0x55d6d60, 0x55d6db6, 0x55d6ee8, 0x80)]
validate, apply = 0x3c08a60, 0x3c07ba0
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
check(relative[0x64e7df8] == validate and relative[0x64e7e00] == apply, "pair")
from capstone.x86_const import X86_OP_MEM, X86_OP_REG, X86_REG_RSP


def stack(op):
    return op.type == X86_OP_MEM and op.mem.base == X86_REG_RSP and not op.mem.index


copies = []
for start, first, second, base in pairs:
    code = {i.address: i for i in decoder.disasm(data(start), start)}
    for pc, slot in [(first, 0x64e7df8), (second, 0x64e7e00)]:
        call = code[pc]
        check(call.mnemonic == "call" and pc+call.size+call.disp == slot, pc)
        check(code[pc-3].op_str == "rsi, r15", pc)
    check(code[first-19].op_str == f"rdi, [rsp + {base:#x}]", "output")
    check(code[second-11].op_str == "rdx, [rsp + 0x160]", "input")
    test, branch = code[first+6], code[first+14]
    check(test.mnemonic == "cmp" and test.op_str == f"dword ptr [rsp + {base:#x}], 1", first)
    check(branch.mnemonic == "jne", branch.address)
    entry = branch.operands[0].imm
    regs, mapping, stores = {}, {}, []
    for pc, ins in code.items():
        if not entry <= pc < second:
            continue
        check(ins.mnemonic in ("mov", "movabs", "movups", "movaps", "lea"), pc)
        dst, src = ins.operands
        if dst.type == X86_OP_REG:
            regs.pop(dst.reg, None)
            if stack(src) and ins.mnemonic != "lea":
                regs[dst.reg] = (src.mem.disp, src.size, pc)
        elif stack(dst) and 0x160 <= dst.mem.disp < 0x1d8:
            check(src.type == X86_OP_REG and src.reg in regs, pc)
            offset, width, read = regs[src.reg]
            check(width == dst.size, pc)
            stores.append((read, pc, offset-base, dst.mem.disp-0x160, width))
            for j in range(width):
                out = dst.mem.disp-0x160+j
                check(out not in mapping, out)
                mapping[out] = offset-base+j
    check(mapping == {i: i+8 for i in range(120)}, stores)
    check([x[-1] for x in stores] == [16]*7+[8], stores)
    copies.append(dict(caller=start, entry=entry, stores=stores))
    print(hex(start), hex(base), len(mapping), len(stores))
ops = {i.address: (i.mnemonic, i.op_str) for start in (validate, apply)
       for i in decoder.disasm(data(start), start)}
for pc, args in [(0x3c08cd5, "qword ptr [rbx + 0x70], r15"),
                 (0x3c08cd9, "qword ptr [rbx + 0x78], r12"),
                 (0x3c07bba, "r14, qword ptr [rdx + 0x68]"),
                 (0x3c07c11, "r13, qword ptr [rdx + 0x70]")]:
    check(ops[pc] == ("mov", args), pc)
for s, kind, key, digest in [
        (validate, "validate", "validation", "3e13f8ac66a8135dfbe3b64554a757ea0ae83c8367977a9cdb6931e652f3683b"),
        (apply, "apply", "application", "582c948c58ef015810e9a8df9f287f3b2aee09a058af4c06405a34510f7c1ec1")]:
    prior = here.parent / ("RE-010-i3919-exchange-question-" + kind)
    meta = (prior / "comparison.json").read_bytes()
    check(sha(meta) == digest, kind)
    row = json.loads(meta)[key]
    body = (prior / (kind + ".bin")).read_bytes()
    check(row["start"] == s and sha(body) == row["source_body_sha256"], s)
    name = row["symbol"]
    funcs = {name: (body, row["relocations"])}
    expected = [entry[-1] for entry in row["destinations"]]
    register(s, name, key, expected, dict(calls=pairs, copies=copies))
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
