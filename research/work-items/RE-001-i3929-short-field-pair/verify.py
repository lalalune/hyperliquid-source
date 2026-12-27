"""Check the single-character field wrappers and their four distinct tail calls."""
import csv
import os
import re
import shutil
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x293d490 t 0x25dad80', '0x3d37600 t 0x44983a0', '0x44fa140 c 0x449a870', '0x520c9e0 c 0x5195870', 'registered 4 668 625 620']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-short-field-pair.json")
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
    ident = f"node115-short-field-pair-{s:x}"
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
    records.append(dict(start=s, end=ends[s], source_offset=offset, symbol=method, relocations=rel,
                        key=key, comparison=result, edges=expected, context=context, branches=branches(dst),
                        source_body_sha256=sha(body), target_body_sha256=sha(dst)))
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="vendored-crates",
                         label=f"MessagePack key wrapper: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and key",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


base = here.parent / "RE-007-i3920-tracker-bool-field"
funcs = {}
source = (here / "probe.rs").read_text()
with tempfile.TemporaryDirectory(dir="work") as folder:
    packet = Path(folder)
    for f in ("build.py", "Cargo.toml.in", "Cargo.lock"):
        shutil.copyfile(base / f, packet / f)
    (packet / "probe.rs").write_text(source)
    out = (packet / "probe").resolve()
    objects = runpy.run_path(str(packet / "build.py"))["build"](out)
    for case in ("t", "c"):
        if case == "c":
            (out / "src/lib.rs").write_text(source.replace('"t"', '"c"'))
            subprocess.run(["cargo", "+1.95.0", "rustc", "--locked", "--offline", "--release",
                            "--target", "x86_64-unknown-linux-gnu", "--target-dir", str(out / "target"),
                            "--lib", "--", "--emit=obj", "-Csave-temps", "-Copt-level=2",
                            "-Cpasses=argpromotion", "-Ccodegen-units=2"], check=True, cwd=out)
        def stable(label):
            label = re.sub(r"17h[0-9a-f]{16}E", "E", label)
            return re.sub(r"\.llvm\.[0-9]+$", "", label)
        (name, (body, fields)), = [(k, v) for obj in objects for k, v in extract(obj, "9key_field17h").items()]
        check(len(body) == 167 and [f["offset"] for f in fields] == [69, 99, 147], case)
        check("types..Tif$GT$" in fields[0]["symbol"], case)
        check(all(f["kind"] == 4 and "do_reserve_and_handle" in f["symbol"] for f in fields[1:]), case)
        funcs[case] = body, [dict(f, symbol=stable(f["symbol"])) for f in fields]
        method = stable(name)
for s, parent, site, key, child, reserve in [
        (0x293d490, 0x2892b80, 0x2892e59, "t", 0x25dad80, 0x231e050),
        (0x3d37600, 0x3be2d80, 0x3be3059, "t", 0x44983a0, 0x43bd910),
        (0x44fa140, 0x4499aa0, 0x4499e1b, "c", 0x449a870, 0x43bd910),
        (0x520c9e0, 0x5194630, 0x5194a16, "c", 0x5195870, 0x5963a10)]:
    ops = {i.address: (i.mnemonic, i.op_str) for p in (parent, s, child) for i in decoder.disasm(data(p), p)}
    check(ops[site] == ("call", hex(s)) and ops[s+68] == ("jmp", hex(child)), site)
    if key == "t":
        check(ops[site-13] == ("lea", "rdx, [rsp + 0x60]"), site)
        check(ends[child]-child == 835, child)
        check(ops[child+92] == ("mov", "dword ptr [rcx + rax], 0x696d696c"), "limi")
        check(ops[child+87] == ("mov", "byte ptr [rcx + rax + 4], 0x74"), "t")
        check(ops[child+194] == ("mov", "word ptr [rcx + rax], 0x6974"), "ti")
        check(ops[child+309] == ("mov", "dword ptr [rcx + rax], 0x67697274"), "trig")
    else:
        check(ops[site-12] == ("lea", "rdx, [r15 + 0x20]"), site)
        check(ends[child]-child == 1370, child)
        for offset, char in zip((274, 367, 473, 732, 817), "tSrsl"):
            inst = ops[child+offset]
            check(inst[0] == "mov" and inst[1].endswith(", " + hex(ord(char))), inst)
    check(data(s)[49] == ord(key) and ends[reserve] - reserve == 142, s)
    other, fields = funcs["c" if key == "t" else "t"]
    check(compare(other, data(s), fields)["non_relocation_difference_offsets"] == [49], key)
    print(hex(s), key, hex(child))
    register(s, key, key, [child, reserve, reserve], dict(parent=parent, call=site, control=[49], wrapper=method))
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
