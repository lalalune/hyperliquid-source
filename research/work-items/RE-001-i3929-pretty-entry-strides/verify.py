"""Verify both timed deque entry loops and their stride arithmetic."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['oh 40 0x3d52ea0 [166, 174, 188, 344, 356, 378, 408, 423]', 'dvp 80 0x3d53b20 [166, 174, 188, 344, 356, 378, 408, 423]', 'registered 2 1924 1766 1764']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

shard = Path("research/byte-windows/foundation-pretty-entry-strides.json")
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
    ident = f"node115-pretty-entry-strides-{s:x}"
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
                         label=f"Pretty deque entry: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked writer and callback",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


prior = here.parent / "RE-001-node115-pretty-time-deques"
meta = (prior / "census.json").read_bytes()
check(sha(meta) == "15d6a9a78f3e7a7efb08d4090420499cea7963f834c6cebe9930216a3a41bdec", "census")
rows = [x["caller_comparison"] for x in json.loads(meta)["records"]]
funcs = {r["symbol"]: (bytes.fromhex(r["source_hex"]), r["relocations"]) for r in rows}
ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
differences = [166, 174, 188, 344, 356, 378, 408, 423]
for n, (s, outer, load, site, key, callback, power) in enumerate([
        (0x4662170, 0x3d2db20, 0x3d2db28, 0x3d2db34, "oh", 0x3d52ea0, 3),
        (0x4668a60, 0x44d27a0, 0x44d2889, 0x44d2898, "dvp", 0x3d53b20, 4)]):
    row = rows[n]
    name = row["symbol"]
    body, rel = funcs[name]
    check(row["start"] == s and sha(body) == row["source_body_sha256"], s)
    check("serialize_entry" in name and "VecDeque" in name, name)
    check(any(w["start"] == callback and w["end"] == ends[callback] for w in windows), callback)
    writer = {i.address: i for i in decoder.disasm(data(outer), outer)}
    check(writer[site].mnemonic in ("call", "jmp") and writer[site].op_str == hex(s), key)
    check(writer[load].mnemonic == "lea" and "rip" in writer[load].op_str, load)
    addr = load + writer[load].size + writer[load].disp
    check(elf[ro+addr:ro+addr+len(key)] == key.encode(), key)
    expected = [0x4713ba0, callback, callback, 0x64df508, 0x43bd910, 0x43bd910, 0x7db8e6,
                0x6493ad0, 0x64df730, 0x43bd910, 0x43bd910, 0x43bd910, 0x7db8e6, 0x6493b18,
                0x64df730, 0x43bd910, 0x6493860, 0x64df520, 0x6493890, 0x64df848]
    check([int(x["dest"], 16) for x in row["bindings"]] == expected, "destinations")
    other, other_rel = funcs[rows[1-n]["symbol"]]
    check(compare(other, data(s), other_rel)["non_relocation_difference_offsets"] == differences, "swap")
    stride = 5 << power
    check([body[p] for p in differences] == [power]*3 + [stride, 256-stride, power, stride, 256-stride], key)
    ins = {i.address: (i.mnemonic, i.op_str) for i in decoder.disasm(body, 0)}
    for off, src, dst in [(163, "rax", "rsi"), (171, "rcx", "r12"), (375, "r15", "r15")]:
        check(ins[off] == ("shl", f"{src}, {power}"), off)
        check(ins[off+4] == ("lea", f"{dst}, [{src} + {src}*4]"), off)
    inverse = 0xcccccccccccccccd
    check(ins[185] == ("shr", f"rax, {power}") and ins[189] == ("movabs", f"r13, {inverse:#x}")
          and ins[199] == ("imul", "r13, rax"), "count")
    for cap in range(1, 33):
        for head in range(cap):
            for count in range(cap+1):
                first = min(cap-head, count)
                span = first*stride
                recovered = (span >> power)*inverse % (1 << 64)
                check(recovered == first and span+(count-first)*stride == count*stride, cap)
    print(key, stride, hex(callback), differences)
    register(s, name, key, expected, dict(outer=outer, site=site, key_address=addr, callback=callback,
             stride=stride, inverse=inverse, swapped_differences=differences))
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
