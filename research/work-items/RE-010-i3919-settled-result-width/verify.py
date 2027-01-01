"""Check the two settled map results and their independent stride witnesses."""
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
shard = Path("research/byte-windows/exchange-settled-result-width.json")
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
    ident = f"node115-settled-result-width-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="exchange", dependency="rust-core",
                         label=f"Settled result cleanup: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and decoder",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


prior = here.parent / "RE-007-risk-spot-result"
raw = (prior / "bodies.bin").read_bytes()
meta = (prior / "records.json").read_bytes()
check(sha(raw) == "4a9230b527c1b37ba64ae074d2b93a54b94e62c84c3eccc79d43827fd58e1f79", "archive")
check(sha(meta) == "e1e354fe3fbca71bd48c1f48da89f9b2a7f91ec590b83ac5b410ce5e1342940d", "metadata")
rows = json.loads(meta)["records"][1:]
check([row["source_offset"] for row in rows] == [392, 680], "offsets")
funcs = {row["symbol"]: (raw[row["source_offset"]:row["source_offset"]+288], row["relocations"])
         for row in rows}
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
for slot, dest in [(0x64df4a0, 0x635de30), (0x64df520, 0x1681da0), (0x64df4c0, 0x1680cab),
                   (0x647a820, 0x43b901), (0x647a910, 0x43b901)]:
    check(relative[slot] == dest, slot)
base = sec[".data.rel.ro"]["offset"] - sec[".data.rel.ro"]["address"]
for loc, line, column in [(0x647a820, 2489, 9), (0x647a910, 169, 43)]:
    check(struct.unpack_from("<QQII", elf, base+loc) == (0, 69, line, column), loc)
ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
check(elf[ro+0x43b901:ro+0x43b901+69].endswith(b"hashbrown-0.15.2/src/raw/mod.rs"), "source")


def ops(addr):
    check(any(w["start"] == addr and w["end"] == ends[addr] for w in windows), addr)
    return {i.address-addr: (i.mnemonic, i.op_str) for i in decoder.disasm(data(addr), addr)}


root = ops(0x3089400)
for n, (s, kind, sites, decoder_pc, jt, vec, cleanup, power, inc, reg) in enumerate([
        (0x301ffc0, "SettledOutcomeSpec", [0x30895da, 0x308978e], 0x3339990, 0x6588d8,
         0x3da62a0, 0x301bd10, 6, 48, "r14"),
        (0x30205c0, "SettledQuestionSpec", [0x308a220, 0x308aacd], 0x31ef750, 0x65892c,
         0x3da7ba0, 0x301c380, 5, 36, "rbx")]):
    row = rows[n]
    name = row["symbol"]
    body, rel = funcs[name]
    check(kind in name and row["start"] == s and sha(body) == row["source_body_sha256"], kind)
    check([0x3089400+off for off, op in root.items() if op == ("call", hex(decoder_pc))] == sites, sites)
    calls = [off for off, op in ops(decoder_pc).items() if op == ("call", hex(s))]
    check(calls == [0x794, 0x93e, 0x950, 0x96e], calls)
    targets = [jt+x-s for x in struct.unpack_from("<7i", elf, ro+jt)]
    check(targets == [60, 60, 197, 197, 197, 171, 171], targets)
    stride = 3 << power
    check(ops(vec)[inc] == ("add", f"{reg}, {stride:#x}"), "element step")
    drop = ops(cleanup)
    check(drop[7] == ("call", hex(vec)), "shared drop")
    for off in (24, 70):
        check(drop[off] == ("shl", f"rax, {power}"), "release scale")
        check(drop[off+4] == ("lea", "rsi, [rax + rax*2]"), "tripling")
    expected = [jt, 0x3025e80, 0x64df4a0, vec, 0x64df4a0, 0x647a820, 0x647a910, 0x64df520,
                0x64df4a0, 0x63f0a50, cleanup, 0x63f0a50, 0x64df4c0]
    check([int(r["resolved"], 16) for r in rel] == expected, "archive edges")
    other, other_rel = funcs[rows[1-n]["symbol"]]
    check(compare(other, data(s), other_rel)["non_relocation_difference_offsets"] == [164, 242], "swap")
    check(body[164] == body[242] == power, kind)
    print(kind, stride, hex(vec), hex(cleanup))
    register(s, name, kind, expected, dict(root_calls=sites, decoder=decoder_pc, calls=calls,
             switch=targets, stride=stride, step_offset=inc, swapped_differences=[164, 242]))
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
