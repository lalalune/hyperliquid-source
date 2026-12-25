"""Compare nested payload and boxed dispatch on normal and unwind paths."""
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


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
import subprocess
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-nested-box-selector.json")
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
    ident = f"node115-nested-box-selector-{s:x}"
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
                         label=f"Payload selector: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and nested release",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


with tempfile.TemporaryDirectory(dir="work") as folder:
    p = Path(folder)
    (p / "probe.rs").write_bytes((here / "probe.rs").read_bytes())
    subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                    "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0",
                    "-Clto=thin", "-Ccodegen-units=16", "-Cllvm-args=-inline-threshold=450",
                    "-Cllvm-args=-rotation-max-header-size=2", "-Csave-temps", "-Clinker=true","-Cllvm-args=-inline-cold-callsite-threshold=450","-Cllvm-args=-inlinecold-threshold=450",
                    "--out-dir", str(p), str(p / "probe.rs")], check=True)
    funcs = {}
    for obj in p.glob("probe.probe.*rcgu.o"):
        for k,(b,r) in extract(obj,"5Owner").items():
            if len(b)==193 and "drop_in_place" in k:
                funcs[k]=b,r
from map_probe_symbols import portable_name
def stable(symbol):
    if re.fullmatch(r"anon\.[0-9a-f]{32}\.[0-9]+(?:\.llvm\.[0-9]+)?", symbol):
        return "anon." + symbol.split(".")[2]
    return portable_name(symbol)

funcs = {stable(k): (b, [dict(f, symbol=stable(f["symbol"])) for f in fields])
         for k, (b, fields) in funcs.items()}
name, = funcs
def code(addr):
    return {i.address-addr:i for i in decoder.disasm(data(addr),addr)}
rows = [
    (0x36cdc50,[0x64df4a0,0x64df4a0,0x64df4a0,0x63f0a50],[
        (0x35cac10,1269),
    ]),
    (0x36d3150,[0x64df4a0,0x64df4a0,0x64df4a0,0x63f0a50],[
        (0x35c4920,360),(0x35c4eb0,328),(0x35c6260,378),
    ]),
    (0x3cedba0,[0x64df4a0,0x64df4a0,0x64df4a0,0x63f0a50],[
        (0x3b88a60,1266),
    ]),
]
for s,expected,callers in rows:
    for parent,off in callers:
        call = code(parent)[off]
        check(call.mnemonic=="call" and call.op_str==hex(s),"caller")
    dec = code(s)
    check(dec[11].op_str=="rdx, 3" and dec[20].mnemonic=="cmovae","outer")
    check(dec[35].op_str=="eax, 2" and dec[38].op_str==dec[27].op_str==hex(s+134),"inner")
    check(dec[85].op_str=="rax" and dec[87].disp==dec[143].disp==8,"dynamic drop")
    check(dec[96].disp==dec[152].disp==16,"alignment")
    print(hex(s),len(callers),*[hex(t) for t in expected])
    register(s,name,f"entry {s:#x}",expected,dict(callers=callers))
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
    elif file == shard:
        live_doc = json.loads(file.read_bytes())
        exp_doc = json.loads(data)
        check(live_doc.get("schema_version") == exp_doc.get("schema_version") and len(live_doc["windows"]) == len(exp_doc["windows"]), file)
        for live, exp in zip(live_doc["windows"], exp_doc["windows"]):
            orig = live
            while isinstance(orig.get("prior_candidate"), dict) and evidence.parent.name not in str(orig.get("evidence", "")):
                orig = orig["prior_candidate"]
            check((live["id"], live["start"], live["end"], live["target_body_sha256"]) == (exp["id"], exp["start"], exp["end"], exp["target_body_sha256"]), file)
            check(orig == exp, file)
    else:
        check(file.read_bytes() == data, file)
