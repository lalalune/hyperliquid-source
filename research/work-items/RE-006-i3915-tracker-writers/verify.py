"""Check the two open_order_tracker writers and the user_to_data sequence."""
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
shard = Path("research/byte-windows/orderbook-tracker-writers.json")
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
    ident = f"node115-tracker-writer-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="orderbook",
                         label=f"OpenOrderTracker: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, parent, row stride and both keys",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


def stable(label):
    label = re.sub(r"17h[0-9a-f]{16}E", "E", label)
    label = re.sub(r"\.llvm\.[0-9]+$", "", label)
    return re.sub(r"^anon\.[0-9a-f]{32}\.", "anon.", label)


def literal_sections(obj):
    raw = obj.read_bytes()
    for item in sections(raw):
        start = item["offset"]
        yield item["name"], raw[start:start+item["size"]]


manifest = """
[workspace]
members=["lib","app","g2"]
resolver="2"
[profile.release]
opt-level=3
lto="thin"
overflow-checks=true
codegen-units=16
[patch.crates-io]
autocfg={path="../../src/node-runtime/vendor/autocfg-1.5.1"}
byteorder={path="../../src/node-runtime/vendor/byteorder-1.5.0"}
num-traits={path="../../src/node-runtime/vendor/num-traits-0.2.19"}
proc-macro2={path="../../src/node-runtime/vendor/proc-macro2-1.0.107"}
quote={path="../../src/node-runtime/vendor/quote-1.0.47"}
rmp={path="rmp"}
rmp-serde={path="codec"}
serde={path="../../src/node-runtime/vendor/serde-1.0.229"}
serde_core={path="../../src/node-runtime/vendor/serde_core-1.0.229"}
serde_derive={path="../../src/node-runtime/vendor/serde_derive-1.0.229"}
syn={path="../../src/node-runtime/vendor/syn-3.0.10"}
unicode-ident={path="../../src/node-runtime/vendor/unicode-ident-1.0.27"}
"""
base = here.parent / "RE-002-node115-p19-l1map-rmp-encoders/harness"
funcs = {}
models = []
with tempfile.TemporaryDirectory(dir="work") as folder:
    p = Path(folder)
    for crate in ("g2", "lib", "app"):
        shutil.copytree(base / crate, p / crate)
    app = p / "app/Cargo.toml"
    app.write_text(app.read_text(encoding="utf-8").split("[dependencies.tikv")[0] +
                   '[dependencies.p19_g2]\npath="../g2"\n', encoding="utf-8")
    (p / "app/src/main.rs").write_bytes((here / "probe.rs").read_bytes())
    shutil.copytree("src/node-runtime/vendor/rmp-0.8.15", p / "rmp")
    shutil.copytree("src/node-runtime/vendor/rmp-serde-1.3.0", p / "codec")
    group = p / "g2/src/lib.rs"
    group.write_text(group.read_text(encoding="utf-8").replace("pub fn run() {", "pub fn run() { keep_model();") + """
use serde::Serialize;
#[derive(Serialize, Default)]
struct OpenOrderTracker {
    user_to_data: Vec<([u8; 20], [u64; 11])>,
}
type Named<'a> = &'a mut rmp_serde::Serializer<
    &'a mut Vec<u8>,
    rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>,
>;
fn keep_model() {
    std::hint::black_box(<OpenOrderTracker as Serialize>::serialize::<Named> as *const ());
}
""", encoding="utf-8")
    (p / "Cargo.toml").write_text(manifest, encoding="utf-8")
    (p / "Cargo.lock").write_bytes((here / "Cargo.lock").read_bytes())
    triple = "x86_64-unknown-linux-gnu"
    subprocess.run(["cargo", "+1.95.0", "rustc", "-p", "p19_app", "--target", triple,
                    "--manifest-path", str(p / "Cargo.toml"), "--offline", "--locked", "--release",
                    "--quiet", "--", "-Cllvm-args=-import-instr-limit=50",
                    "-Clinker=true"], check=True, env=dict(os.environ, RUSTFLAGS="-Csave-temps",
                    CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str((p / "target").resolve())))
    for obj in (p / "target" / triple / "release/deps").glob("p19_app-*.rcgu.o"):
        for k, (body, fields) in extract(obj, "OpenOrderTracker").items():
            check([f["offset"] for f in fields] == [48, 92, 116, 129, 149], fields)
            for f, fragment in zip(fields, ("write_map_len", "write_array_len", "rodata", "write_str", "collect_seq")):
                check(fragment in f["symbol"], f)
            (literal,) = [b for label, b in literal_sections(obj)
                          if label == fields[2]["symbol"]]
            check(literal == b"user_to_data", literal)
            fields[2]["symbol"] = "rodata.user_to_data"
            models.append((stable(k), body, [dict(f, symbol=stable(f["symbol"])) for f in fields]))
(name, body, fields), = models
funcs[name] = body, fields
for s, parent, outer, value, expected in [
        (0x2d172c0, 0x27502f0, 0x5f69ad, 201, [0x25e7670, 0x25e7940, 0x616a4c, 0x25e8750, 0x22137b0]),
        (0x517e770, 0x5aec940, 0x93e7ad, 203, [0x57ce100, 0x57ceba0, 0x91e9eb, 0x57cf860, 0x527fcf0])]:
    child = expected[-1]
    ops = {i.address: i for p in (parent, child) for i in decoder.disasm(data(p), p)}
    lea = ops[parent+588]
    check(lea.mnemonic == "lea" and lea.address+lea.size+lea.disp == outer, outer)
    check(elf[outer:outer+18] == b"open_order_tracker" and ops[parent+595].op_str == "edx, 0x12", outer)
    check(ops[parent+603].op_str == hex(expected[3]) and ops[parent+618].op_str == "rsi, [r15 + 0xa8]", parent)
    check(ops[parent+633].mnemonic == "call" and ops[parent+633].op_str == hex(s), parent)
    check(ops[child+value].mnemonic == "imul" and ops[child+value].op_str.endswith(", 0x70"), child)
    check(elf[expected[2]:expected[2]+12] == literal, s)
    diff = compare(body, data(0x5360a20), fields)["non_relocation_difference_offsets"]
    check(diff == [121], diff)
    register(s, name, "user_to_data", expected, dict(parent=parent, call=parent+633, stride=112, control=diff))
    print(hex(s), hex(child), diff)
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
