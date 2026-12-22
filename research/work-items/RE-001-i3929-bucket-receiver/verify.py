"""Bind the map cleanup to its decoder, overflow sites and error table."""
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
shard = Path("research/byte-windows/foundation-bucket-receiver.json")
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
    ident = f"node115-bucket-receiver-{s:x}"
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
                         label=f"IndexMap result cleanup: {key}",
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
hashbrown = { version = "=0.15.2", default-features = false, features = ["allocator-api2","inline-more","equivalent","raw-entry"] }
indexmap="=2.7.1"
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
indexmap={path="../../src/node115-risk-spot-hold-reserve/vendor/indexmap-2.7.1"}
hashbrown={path="../../src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2"}
equivalent={path="../../src/node115-risk-spot-hold-reserve/vendor/equivalent-1.0.3"}
allocator-api2 = { path = "../../research/work-items/RE-001-node115-alt-indexmap-dupkey-visitors/harness/allocator-api2" }
"""
funcs = {}
tables = {392: [63, 63, 264, 264, 264, 229, 229], 414: [63, 63, 270, 270, 270, 235, 235]}
with tempfile.TemporaryDirectory(dir="work") as folder:
    p = Path(folder)
    (p / "src").mkdir()
    (p / "src/main.rs").write_bytes((here / "probe.rs").read_bytes())
    (p / "Cargo.lock").write_bytes((here / "Cargo.lock").read_bytes())
    (p / "Cargo.toml").write_text(manifest)
    triple = "x86_64-unknown-linux-gnu"
    subprocess.run(["cargo", "+1.95.0", "rustc", "--target", triple, "--manifest-path", str(p / "Cargo.toml"),
                    "--offline", "--locked", "--release", "--quiet", "--features", "drop_by_reference", "--",
                    "-Csave-temps", "-Clinker=true"], check=True,
                   env=dict(os.environ, RUSTFLAGS="-Csymbol-mangling-version=v0", CARGO_INCREMENTAL="0",
                            CARGO_TARGET_DIR=str((p / "target").resolve())))
    for obj in (p / "target" / triple / "release/deps").glob("app-*.app.*rcgu.o"):
        for k, (b, fields) in extract(obj, "IndexMap").items():
            if len(b) not in tables:
                continue
            cases = tables[len(b)]
            raw = obj.read_bytes()
            tab, = [x for x in sections(raw) if x["name"] == ".rela.rodata." + k]
            entries = list(struct.iter_unpack("<QQq", raw[tab["offset"]:tab["offset"]+tab["size"]]))
            check([(o, i & 0xffffffff, a-o) for o, i, a in entries] ==
                  [(4*j, 2, c) for j, c in enumerate(cases)], "object table")
            check(fields[0]["symbol"] == ".rodata." + k, "table reference")
            funcs[k] = b, fields
from map_probe_symbols import portable_name
def stable(symbol):
    if re.fullmatch(r"anon\.[0-9a-f]{32}\.[0-9]+(?:\.llvm\.[0-9]+)?", symbol):
        return "anon." + symbol.split(".")[2]
    return portable_name(symbol)

funcs = {stable(k): (b, [dict(f, symbol=stable(f["symbol"])) for f in fields])
         for k, (b, fields) in funcs.items()}
check(len(funcs) == 2, list(funcs))
ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
loc = sec[".data.rel.ro"]["offset"] - sec[".data.rel.ro"]["address"]
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
for a, line, col in [(0x647a820, 2489, 9), (0x647a910, 169, 43)]:
    check(struct.unpack_from("<QII", elf, a+loc+8) == (69, line, col), a)
    path = relative[a]+ro
    check(elf[path:path+69].endswith(b"/hashbrown-0.15.2/src/raw/mod.rs"), line)
free = 0x64df4a0
check(relative[free] == 0x635de30 and relative[0x64df520] == 0x1681da0, "slots")
def verify_case(s, name, table, parents, calls):
    ops = {i.address: (i.mnemonic, i.op_str) for p in (s, *parents) for i in decoder.disasm(data(p), p)}
    check([pc for pc, op in ops.items() if op == ("call", hex(s))] == calls, calls)
    check([table+x-s for x in struct.unpack_from("<7i", elf, ro+table)] == cases, table)
    check(all(s+c in ops for c in cases), "instruction boundaries")
    check(ops[s+cases[0]] == ("add", "rdi, 0x10"), "error reference")
    check(ops[s+cases[0]+18] == ("jmp", "0x3025e80"), "error helper")
    return ops


panic = 0x64df4c0
check(relative[panic] == 0x1680cab, panic)
for s, length, parent, table, drop, vector, width, first, second, scale, last, cleanup, alt in [
    (0x301e170, 392, 0x331edb0, 0x658600, 0x392ffe0, 0x30176f0, 56, 205, 348, 220, 363, 315, 0x18960f0),
    (0x3013710, 414, 0x3216f80, 0x65765c, 0x3d91580, 0x30089e0, 152, 208, 367, 223, 382, 321, 0x188bc90),
]:
    name, = [k for k, (body, _) in funcs.items() if len(body) == length]
    cases = tables[length]
    calls = [parent+x for x in (0x794, 0x93e, 0x950, 0x96e)]
    expected = [table, 0x3025e80, free, drop, free, 0x647a820, 0x647a910, 0x64df520,
                vector, panic, drop, free, 0x63f0a50, panic]
    ops = verify_case(s, name, table, [parent], calls)
    check(ops[s+first] == ops[s+second] == ("call", hex(drop)), "element")
    check(ops[s+scale] == ops[s+last] == ("imul", f"rsi, r12, {width:#x}"), "scale")
    check(ops[s+cleanup] == ("call", hex(vector)), "vector")
    check(ops[s+178] == (("lea", "rdi, [rbx + 8]") if width == 56 else ("inc", "r13")), "receiver")
    if width == 152:
        check(ops[s+181] == ("mov", "rdi, rbx"), "bucket base")
    check(ops[s+198] == ("lea", f"r15, [rdi + {width:#x}]"), "cursor")
    body, fields = funcs[name]
    diff = compare(body, data(alt), fields)["non_relocation_difference_offsets"]
    check(diff == [64, 65], diff)
    print(hex(s), hex(table), len(calls), width, diff)
    register(s, name, f"{width}-byte receiver", expected, dict(calls=calls, cases=cases, control=diff))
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
        check(file.read_bytes() == data, file)
