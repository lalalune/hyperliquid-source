"""Check the optional Tif field with an alternative key and enum."""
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
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-tif-option-field.json")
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
    ident = f"node115-tif-option-field-{s:x}"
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
                         label=f"MessagePack optional field: {key}",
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
    for case in ("Tif", "Tpsl"):
        if case == "Tpsl":
            (out / "src/lib.rs").write_text(source.replace("Tif", case).replace('"t"', '"s"'))
            subprocess.run(["cargo", "+1.95.0", "rustc", "--locked", "--offline", "--release",
                            "--target", "x86_64-unknown-linux-gnu", "--target-dir", str(out / "target"),
                            "--lib", "--", "--emit=obj", "-Csave-temps", "-Copt-level=2",
                            "-Cpasses=argpromotion", "-Ccodegen-units=2"], check=True, cwd=out)
        def stable(label):
            label = re.sub(r"17h[0-9a-f]{16}E", "E", label)
            return re.sub(r"\.llvm\.[0-9]+$", "", label)
        (name, (body, fields)), = [(k, v) for obj in objects for k, v in extract(obj, "10time_field17h").items()]
        check(len(body) == 264 and [f["offset"] for f in fields] == [121, 151, 202, 248], case)
        check(f"types..{case}$GT$" in fields[0]["symbol"], case)
        check(all(f["kind"] == 4 and "do_reserve_and_handle" in f["symbol"] for f in fields[1:]), case)
        if case == "Tif":
            funcs[stable(name)] = body, [dict(f, symbol=stable(f["symbol"])) for f in fields]
        else:
            check(compare(body, data(0x44f83e0), fields)["non_relocation_difference_offsets"] == [49, 59], case)
s = 0x44f83e0
parent = 0x4499aa0
site = 0x4499dff
ops = {i.address: (i.mnemonic, i.op_str) for p in (parent, s) for i in decoder.disasm(data(p), p)}
check(ops[site-15] == ("lea", "rdx, [r15 + 0x10d]") and ops[site] == ("call", hex(s)), parent)
check(data(s)[49] == ord("t") and data(s)[59] == 5 and data(s)[82] == 0xc0, "key, niche and nil")
check(ops[s+120] == ("jmp", "0x4497590"), "Tif")
for addr, ident in [(0x4497590, "node115-fp-ser-orderbook-4497590"), (0x43bd910, "node115-coll-w12-43bd910")]:
    check(any(w["id"] == ident and w["start"] == addr and w["end"] == ends[addr] for w in windows), ident)
expected = [0x4497590] + [0x43bd910]*3
register(s, next(iter(funcs)), "t", expected, dict(parent=parent, call=site, displacement=269, control=[49, 59]))
print("Tif", hex(s), hex(site), "control", 49, 59, flush=True)
print("registered", len(records), len(archive_data),
      sum(r["comparison"]["raw_equal_bytes"] for r in records),
      sum(r["comparison"]["equal_non_relocation_bytes"] for r in records), flush=True)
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
