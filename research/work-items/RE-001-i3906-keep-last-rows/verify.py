"""Check three keep-last Vec deduplication loops."""
import csv
import os
import re
import shutil
import tomllib
import hashlib
import json
from pathlib import Path
import runpy
import sys
import tempfile

import capstone


sys.path.insert(0, "tools")
from byte_progress import compare, load_registry
from elf_index import sections
from packet_files import unchanged


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
import subprocess

EXPECTED_OFFLINE_LOG_EXACT = ['22 0x3c6d500 0x3d9b280 357 keep-first max 227', '48 0x4d55d28 0x5b2c860 326 keep-first max 238', '80 0x4d545b1 0x5b2cb80 436 keep-first max 256', 'registered 3 1119 1119 1119']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-keep-last-rows.json")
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
    ident = f"node115-keep-last-rows-{s:x}"
    check(not any(w["start"] < ends[s] and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    result = compare(body, dst, rel)
    check(result["raw_equal"] and branches(body) == branches(dst), key)
    for pos in range(len(dst)):
        bad = bytearray(dst)
        bad[pos] ^= 1
    offset = len(archive_data)
    archive_data.extend(body)
    records.append(dict(start=s, end=ends[s], source_offset=offset, symbol=name, relocations=rel,
                        key=key, comparison=result, edges=expected, context=context, branches=branches(dst),
                        source_body_sha256=sha(body), target_body_sha256=sha(dst)))
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-alloc",
                         label=f"Vec dedup_by: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and decoder",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


def build(source):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "probe.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--crate-type", "bin", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=16", "-Csymbol-mangling-version=v0",
                        "-Cllvm-args=-inline-instr-cost=7", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        funcs = {}

        for obj in path.glob("probe.probe.*.rcgu.o"):
            funcs.update(extract(obj,"compact|dedup_by"))
        return funcs


source = (here / "probe.rs").read_text()
for s, caller, site, disp, width, words in [
        (0x3d9b280, 0x3c6d480, 0x3c6d500, 64, 22, "u8; 2"),
        (0x5b2c860, 0x4d55cc0, 0x4d55d28, 8, 48, "u64; 3"),
        (0x5b2cb80, 0x4d54540, 0x4d545b1, 8, 80, "u64; 7")]:
    code = source.replace("u64; 7", words)
    funcs = build(code)
    name, = [k for k in funcs if "dedup_by" in k]
    body, rel = funcs[name]
    check(not rel and body == data(s), width)
    control = build(code.replace("std::mem::swap(a, b);", ""))
    longest = max(len(b) for b, _ in control.values())
    check(longest < len(body), "keep first")
    if width == 22:
        other = build(code.replace("u8; 2]", "u16; 1]"))
        check(other[name] == (body, rel), "two-byte layout")
    ops = {i.address: i for i in decoder.disasm(data(caller), caller)}
    check(ops[site-5].mnemonic == "lea" and ops[site-5].op_str.startswith("rdi, [rsp") and ops[site-5].operands[1].mem.disp == disp, "argument")
    check(ops[site].mnemonic == "call" and ops[site].op_str == hex(s), "dedup")
    for n, reg in enumerate(("rcx", "rax", "rdx")):
        inst = ops[site+5+n*5]
        check(inst.mnemonic == "mov" and inst.op_str.startswith(reg + ", qword ptr [rsp"), reg)
        check(inst.operands[1].mem.disp == disp+8*n, "vector")
    check(ops[site+20].mnemonic == "cmp" and ops[site+20].op_str == "rdx, 0x40", "map threshold")
    print(width, hex(site), hex(s), len(body), "keep-first max", longest)
    register(s, name, f"{width}-byte rows", [], dict(caller=caller, call=site, stack_offset=disp,
             stride=width, words=words, keep_first_max=longest, caller_sha256=sha(data(caller))))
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
