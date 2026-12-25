"""Rebuild two JSON Result cleanups and check all eight parent calls."""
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
from map_probe_symbols import portable_packet


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
import subprocess
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-json-map-row48.json")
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
    ident = f"node115-json-map-row48-{s:x}"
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
                         label=f"JSON Result cleanup: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and decoder",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


base = here.parent / "RE-001-node115-foundation-smallmap-result-drops/harness"
original = (base / "src/main.rs").read_text()
prefix = original[original.index("use std::{alloc"):].split("fn keep() { black_box(drop_in_place")[0]
prefix = "use serde_json::Error;\n" + prefix + "fn keep() { black_box(drop_in_place::<io::Error> as unsafe fn(_)); }\n"
prior = (here.parent / "RE-001-node115-json-row96/build.sh").read_text()
model = prior[prior.index("\nfn main() {"):].split("    sample::<K,V>();")[0]
model += """    sample::<K,V>();
    sample::<[u64;3],Vec<Vec<u64>>>();
    sample::<[u64;3],Vec<String>>();
    sample::<[u64;3],[Vec<u64>;3]>();
}
"""
manifest = (base / "Cargo.toml").read_text().replace("../../RE-002", "../../research/work-items/RE-002")
manifest = manifest.replace("../../../../src/", "../../src/")
patches = ["[patch.crates-io]"]
for package, version in [("quote", "1.0.47"), ("syn", "3.0.10"), ("proc-macro2", "1.0.107"),
                         ("unicode-ident", "1.0.27")]:
    patches.append(f'{package} = {{ path = "../../src/node-runtime/vendor/{package}-{version}" }}')
funcs = {}
with tempfile.TemporaryDirectory(dir="work") as folder:
    p = Path(folder)
    (p / "src").mkdir()
    (p / "src/main.rs").write_text(prefix + model)
    (p / "Cargo.toml").write_text(manifest.replace(patches[0], "\n".join(patches)))
    (p / "Cargo.lock").write_bytes((base / "Cargo.lock").read_bytes())
    triple = "x86_64-unknown-linux-gnu"
    subprocess.run(["cargo", "+1.95.0", "rustc", "--target", triple, "--manifest-path", str(p / "Cargo.toml"),
                    "--offline", "--release", "--quiet", "--features", "drop_by_reference", "--",
                    "-Csave-temps", "-Clinker=true"], check=True,
                   env=dict(os.environ, RUSTFLAGS="-Csymbol-mangling-version=v0", CARGO_INCREMENTAL="0",
                            CARGO_TARGET_DIR=str((p / "target").resolve())))
    for obj in (p / "target" / triple / "release/deps").glob("smallmap_drops-*.smallmap_drops.*rcgu.o"):
        funcs.update(extract(obj, "L1Map"))
names = sorted(k for k, (b, _) in funcs.items() if len(b) == 302 and "L1MapAyj3_I" in k)
control, = [(b, rel) for k, (b, rel) in funcs.items() if len(b) == 302 and "L1MapAyj3_A" in k]
check(len(names) == 2 and funcs[names[0]][0] == funcs[names[1]][0], "two models")
rows = [(0x2de9ee0, 0x2d84360, 0x2500da0, 0x2481490), (0x2dee930, 0x2d96820, 0x24fba40, 0x2481f00)]
free = 0x64df4a0
for name, (s, parent, deque, tree) in zip(names, rows):
    ops = {i.address: (i.mnemonic, i.op_str) for fn in (s, parent, deque)
           for i in decoder.disasm(data(fn), fn)}
    calls = [parent + 0x6d1 + 15*i for i in range(4)]
    for site, disp in zip(calls, [112, 80]*2):
        check(ops[site-5] == ("lea", f"rdi, [rsp + {disp:#x}]") and ops[site] == ("call", hex(s)), site)
    for offset in (170, 278):
        check(ops[s+offset] == ("shl", "rbx, 4") and ops[s+offset+4] == ("lea", "rsi, [rbx + rbx*2]"), s)
    for offset in (0x133, 0x1f3):
        check(ops[deque+offset] == ("add", "r15, 0x30"), deque)
    check(compare(control[0], data(s), control[1])["non_relocation_difference_offsets"] == [173, 281], "96")
    expected = [free, deque, tree, 0x2df7230, free, free, 0x63f0a50]
    print(hex(s), "calls", len(calls), "stride", 48)
    register(s, name, hex(parent), expected, dict(calls=calls, control=[173, 281], model=sha((prefix+model).encode())))
print("registered", len(records), len(archive_data),
      sum(r["comparison"]["raw_equal_bytes"] for r in records),
      sum(r["comparison"]["equal_non_relocation_bytes"] for r in records))
files = {archive: archive_data, evidence: encode(dict(target_sha256=sha(elf), records=records)),
         shard: encode(dict(schema_version=1, windows=selected))}
db = json.loads(index.read_bytes())
if not emit:
    pinned = evidence.read_bytes()
    check(sha(pinned) == db["evidence_sha256"][str(evidence)], "pinned record")
    check(portable_packet(pinned) == portable_packet(files[evidence]), "recompiled record")
    files[evidence] = pinned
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
