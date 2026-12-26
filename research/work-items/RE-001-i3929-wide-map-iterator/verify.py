"""Bind the 160-byte row cleanup to its iterator and unwind release."""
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
from map_probe_symbols import portable_packet


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
import subprocess

EXPECTED_OFFLINE_EXACT = ['stride 160 case offsets [42, 42, 137, 137, 137, 87, 87]', 'control differences [[119, 123, 158, 162], [119, 158], [123, 162], [123, 162]]', 'registered 1 179 153 151']

def offline_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-wide-map-iterator.json")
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
    ident = f"node115-wide-map-iterator-{s:x}"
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
                         label=f"MessagePack Result cleanup: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and decoder",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


manifest = """
[workspace]
[package]
name="app"
version="0.0.0"
edition="2021"
[features]
drop_by_reference=[]
[dependencies]
rmp-serde="=1.3.0"
serde={version="=1.0.229",features=["derive"]}
[profile.release]
opt-level=3
lto="thin"
overflow-checks=true
codegen-units=16
[patch.crates-io]
autocfg={path="../../src/node-runtime/vendor/autocfg-1.5.1"}
byteorder={path="../../src/node-runtime/vendor/byteorder-1.5.0"}
num-traits={path="../../src/node-runtime/vendor/num-traits-0.2.19"}
paste={path="../../src/node115-l1-block-number-precompile/vendor/paste-1.0.15"}
proc-macro2={path="../../src/node-runtime/vendor/proc-macro2-1.0.107"}
quote={path="../../src/node-runtime/vendor/quote-1.0.47"}
rmp={path="../../src/node115-db/vendor/rmp-0.8.14"}
rmp-serde={path="../../src/node-runtime/vendor/rmp-serde-1.3.0"}
serde={path="../../src/node-runtime/vendor/serde-1.0.229"}
serde_core={path="../../src/node-runtime/vendor/serde_core-1.0.229"}
serde_derive={path="../../src/node-runtime/vendor/serde_derive-1.0.229"}
syn={path="../../src/node-runtime/vendor/syn-3.0.10"}
unicode-ident={path="../../src/node-runtime/vendor/unicode-ident-1.0.27"}
"""
base = here.parent / "RE-001-node115-foundation-smallmap-result-drops/harness"
original = (base / "src/main.rs").read_text()
prefix = original[original.index("use std::{alloc"):].split("fn keep() { black_box(drop_in_place")[0]
prefix = "use rmp_serde::decode::Error;\n" + prefix + "fn keep() { black_box(drop_in_place::<io::Error> as unsafe fn(_)); }\n"
prior = (here.parent / "RE-001-node115-json-row96/build.sh").read_text()
model = prior[prior.index("\nfn main() {"):].split("    sample::<K,V>();")[0]
model += """    sample::<K,V>();
    sample::<[u64;12],V>();
    sample::<[u64;8],V>();
    sample::<[u64;16],V>();
    sample::<[u64;20],V>();
    sample::<[u64;24],V>();
    sample::<[u64;28],V>();
    sample::<[u64;32],V>();
    sample::<[u64;3],Vec<Vec<u64>>>();
    sample::<[u64;3],Vec<String>>();
    sample::<[u64;4],Vec<String>>();
    sample::<[u64;3],(Vec<String>,u64)>();
    sample::<[u64;3],(Vec<u64>,u64)>();
    sample::<[u64;4],Vec<u64>>();
    sample::<[u64;4],Vec<Vec<u64>>>();
}
"""
funcs = {}
cases = [42, 42, 137, 137, 137, 87, 87]
with tempfile.TemporaryDirectory(dir="work") as folder:
    p = Path(folder)
    (p / "src").mkdir()
    (p / "src/main.rs").write_text(prefix + model)
    (p / "Cargo.toml").write_text(manifest)
    triple = "x86_64-unknown-linux-gnu"
    subprocess.run(["cargo", "+1.95.0", "rustc", "--target", triple, "--manifest-path", str(p / "Cargo.toml"),
                    "--offline", "--release", "--quiet", "--features", "drop_by_reference", "--",
                    "-Csave-temps", "-Clinker=true"], check=True,
                   env=dict(os.environ, RUSTFLAGS="-Csymbol-mangling-version=v0", CARGO_INCREMENTAL="0",
                            CARGO_TARGET_DIR=str((p / "target").resolve())))
    for obj in (p / "target" / triple / "release/deps").glob("app-*.app.*rcgu.o"):
        for k, (b, fields) in extract(obj, "L1Map").items():
            if len(b) != 179:
                continue
            raw = obj.read_bytes()
            tab, = [x for x in sections(raw) if x["name"] == ".rela.rodata." + k]
            entries = list(struct.iter_unpack("<QQq", raw[tab["offset"]:tab["offset"]+tab["size"]]))
            check([(o, i & 0xffffffff, a-o) for o, i, a in entries] ==
                  [(4*j, 2, c) for j, c in enumerate(cases)], "object table")
            check(fields[0]["symbol"] == ".rodata." + k, "table reference")
            funcs[k] = b, fields
s, parent, table, deque = 0x3015450, 0x322d850, 0x657988, 0x458eed0
name, = [k for k in funcs if "L1MapAyjc_" in k]
controls = {}
for key, (b, fields) in funcs.items():
    diff = compare(b, data(s), fields)["non_relocation_difference_offsets"]
    if key != name:
        check(bool(diff) and set(diff) <= {119, 123, 158, 162}, key)
        controls[key] = diff
check(len(controls) >= 2 and [123, 162] in controls.values(), "width controls")
ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
check([table+x-s for x in struct.unpack_from("<7i", elf, ro+table)] == cases, table)
ops = {i.address: (i.mnemonic, i.op_str) for p in (s, parent, deque)
       for i in decoder.disasm(data(p), p)}
calls = [0x322e018, 0x322e049, 0x322e056]
check(all(ops[pc] == ("call", hex(s)) for pc in calls), parent)
for pc, mnemonic, args in [
        (0x3015464, "cmp", "rax, 6"), (0x3015468, "ja", "0x30154d9"),
        (0x3015471, "movsxd", "rax, dword ptr [rcx + rax*4]"), (0x3015475, "add", "rax, rcx"),
        (0x3015478, "jmp", "rax"), (0x30154b6, "call", hex(deque)),
        (0x458ef36, "lea", "r12, [rdi + 0xa0]"), (0x458ef56, "lea", "r15, [rdi + 0xa0]"),
        (0x458ef85, "lea", "r12, [r15 + 0xa0]"), (0x458efb5, "lea", "rbp, [r12 + 0xa0]")]:
    check(ops[pc] == (mnemonic, args), pc)
for pc in (0x30154c4, 0x30154eb):
    check(ops[pc] == ("shl", "r15, 5") and ops[pc+4] == ("lea", "rsi, [r15 + r15*4]"), pc)
free = 0x64df4a0
expected = [table, 0x3025e80, 0x3931ce0, deque, free, free, 0x63f0a50]
print("stride", 5 << 5, "case offsets", cases)
print("control differences", sorted(controls.values()))
register(s, name, "160-byte rows", expected, dict(calls=calls, cases=cases, controls=controls))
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
    else:
        check(unchanged(file, data), file)
