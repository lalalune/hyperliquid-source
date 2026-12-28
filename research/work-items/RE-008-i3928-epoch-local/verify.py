"""Check the two local map epoch writers."""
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
shard = Path("research/byte-windows/staking-epoch-local.json")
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
    ident = f"node115-epoch-local-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="staking",
                         label=f"epoch_values: {key}",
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


patches = """[patch.crates-io]

autocfg={path="../../src/node-runtime/vendor/autocfg-1.5.1"}
byteorder={path="../../src/node-runtime/vendor/byteorder-1.5.0"}
num-traits={path="../../src/node-runtime/vendor/num-traits-0.2.19"}
paste={path="../../src/node115-l1-block-number-precompile/vendor/paste-1.0.15"}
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
base = here.parent / "RE-009-i3923-abci-rmp-serde-wave9/abci_rmp_harness"
funcs = {}
with tempfile.TemporaryDirectory(dir="work") as folder:
    p = Path(folder)
    for d in ("src", "base_l1map"):
        shutil.copytree(base / d, p / d)
    shutil.copytree("src/node115-db/vendor/rmp-0.8.14", p / "rmp")
    shutil.copytree("src/node-runtime/vendor/rmp-serde-1.3.0", p / "codec")
    shutil.copyfile(here / "Cargo.lock", p / "Cargo.lock")
    for d in ("", "base_l1map"):
        text = (base / d / "Cargo.toml").read_text(encoding="utf-8").replace("0.228", "0.229").replace("0.8.15", "0.8.14")
        (p / d / "Cargo.toml").write_text("".join(l+"\n" for l in text.splitlines() if "tikv" not in l)
                                         + ("" if d else patches), encoding="utf-8")
    for f in ("lib.rs", "main.rs"):
        src = p / "src" / f
        text = src.read_text(encoding="utf-8").replace("round_to_val: L1Map", "round_to_val: LocalL1Map")
        if f == "main.rs":
            allocator = (here.parent / "RE-006-i3915-tracker-writers/probe.rs").read_text(encoding="utf-8").split("fn main")[0]
            text = allocator + "".join(l+"\n" for l in text.splitlines()[1:]
                                       if not any(w in l for w in ("jemalloc", "global_allocator", "static GLOBAL")))
        src.write_text(text, encoding="utf-8")
    triple = "x86_64-unknown-linux-gnu"
    subprocess.run(["cargo", "+1.95.0", "rustc", "--bin", "abci_rmp_w9", "--target", triple,
                    "--manifest-path", str(p / "Cargo.toml"), "--offline", "--locked", "--release",
                    "--quiet", "--", "-Clinker=true"], check=True, env=dict(os.environ, RUSTFLAGS="-Csave-temps",
                    CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str((p / "target").resolve())))
    for obj in (p / "target" / triple / "release/deps").glob("abci_rmp_w9-*.abci_rmp_w9*.rcgu.o"):
        if obj.read_bytes()[:4] != b"\x7fELF":
            continue
        for k, (body, fields) in extract(obj, "S499|S519").items():
            if "9serialize" not in k:
                continue
            for i, key in ((2, b"initial_round"), (5, b"round_to_val")):
                (b,) = [v for label, v in literal_sections(obj) if label == fields[i]["symbol"]]
                check(b == key, key)
                fields[i]["symbol"] = "rodata." + key.decode()
            funcs[stable(k)] = body, [dict(f, symbol=stable(f["symbol"])) for f in fields]
for s, parent, site, child, stride, control in [
        (0x3be64e0, 0x420b3f0, 0x420b48e, 0x4159450, 32, 0x5aeade0),
        (0x3be66e0, 0x420b5f0, 0x420b68f, 0x4172540, 80, 0x5aeb0f0)]:
    (name,) = [k for k in funcs if f"S{ends[s]-s}" in k]
    body, fields = funcs[name]
    ops = {i.address: i for p in (parent, s) for i in decoder.disasm(data(p), p)}
    lea = ops[parent+119]
    addr = lea.address+lea.size+lea.disp
    check(elf[addr:addr+12] == b"epoch_values" and ops[site].op_str == hex(s), parent)
    check(ops[s+176].op_str == "byte ptr [r14 + 0xb], 0" and ops[s+181].mnemonic == "je", s)
    check(elf[0x7bacc4:0x7bacc4+25] == b"initial_roundround_to_val", s)
    expected = [0x3d4f6d0, 0x3d50270, 0x7bacc4, 0x41c6110, 0x3d517e0, 0x7bacd1, 0x41c6110, child]
    diff = compare(body, data(control), fields)["non_relocation_difference_offsets"]
    check(diff == [180, 181], diff)
    register(s, name, f"stride {stride}", expected, dict(parent=parent, site=site, control=control, diff=diff))
    print(hex(s), stride, hex(child), diff)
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
