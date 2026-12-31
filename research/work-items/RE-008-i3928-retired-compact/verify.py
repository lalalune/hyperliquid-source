"""Bind retired signer map keys and positional writes."""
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
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/staking-retired-compact.json")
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
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n").encode()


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
    ident = f"node115-retired-compact-{s:x}"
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
                         label=f"Retired signer MessagePack row: {key}",
                         source_kind="rustc 1.95.0 rlib unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, sequence caller and two field keys",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


manifest = """
[workspace]
[package]
name = "staking_rows"
version = "0.1.0"
edition = "2024"
publish = false
license = "MIT"

[dependencies]
staking_validator_rmp = { path = "../../research/work-items/RE-008-i3928-staking-validator-rmp" }
staking_hex = { path = "../../research/work-items/RE-008-i3928-staking-rmp-low/hex" }
serde = { version = "=1.0.228", features = ["derive"] }
rmp-serde = "=1.3.0"

[profile.release]
overflow-checks = true
codegen-units = 16

[patch.crates-io]
serde = { path = "../../src/node115-db/vendor/serde-1.0.228" }
serde_core = { path = "../../src/node115-db/vendor/serde_core-1.0.228" }
serde_derive = { path = "../../src/node115-db/vendor/serde_derive-1.0.228" }
rmp-serde = { path = "../../src/node-runtime/vendor/rmp-serde-1.3.0" }
rmp = { path = "../../src/node-runtime/vendor/rmp-0.8.15" }
byteorder = { path = "../../src/node-runtime/vendor/byteorder-1.5.0" }
num-traits = { path = "../../src/node-runtime/vendor/num-traits-0.2.19" }
proc-macro2 = { path = "../../src/node-runtime/vendor/proc-macro2-1.0.107" }
quote = { path = "../../src/node-runtime/vendor/quote-1.0.47" }
syn = { path = "../../src/node115-l1-block-number-precompile/vendor/syn-2.0.119" }
unicode-ident = { path = "../../src/node-runtime/vendor/unicode-ident-1.0.27" }
autocfg = { path = "../../src/node-runtime/vendor/autocfg-1.5.1" }

[features]
counterexample = []
"""
funcs = {}
with tempfile.TemporaryDirectory(dir="work") as folder:
    p = Path(folder)
    (p / "src").mkdir()
    (p / "src/lib.rs").write_bytes((here / "probe.rs").read_bytes())
    (p / "Cargo.lock").write_bytes((here / "Cargo.lock").read_bytes())
    (p / "Cargo.toml").write_text(manifest)
    triple = "x86_64-unknown-linux-gnu"
    subprocess.run(["cargo", "+1.95.0", "rustc", "--target", triple, "--manifest-path", str(p / "Cargo.toml"),
                    "--offline", "--locked", "--release", "--quiet", "--",
                    "-Crelocation-model=pie", "-Cllvm-args=-import-instr-limit=45", "-Csave-temps"], check=True,
                   env=dict(os.environ, RUSTFLAGS="", CARGO_INCREMENTAL="0",
                            CARGO_TARGET_DIR=str((p / "target").resolve())))
    for obj in (p / "target" / triple / "release/deps").glob("staking_rows-*.rcgu.o"):
        for k, (b, fields) in extract(obj, "retired").items():
            if len(b) != 332:
                continue
            funcs[k] = b, fields
from map_probe_symbols import portable_name
def stable(symbol):
    if re.fullmatch(r"anon\.[0-9a-f]{32}\.[0-9]+(?:\.llvm\.[0-9]+)?", symbol):
        return "anon." + symbol.split(".")[2]
    symbol = re.sub(r"(?<=\.Lanon\.)[0-9a-f]{32}(?=\.[0-9]+$)", "#", symbol)
    # Legacy Rust symbols end with a build-specific disambiguator.
    if symbol.startswith("_ZN"):
        symbol = re.sub(r"17h[0-9a-f]{16}E$", "E", symbol)
    return re.sub(r"\.llvm\.[0-9]+$", "", portable_name(symbol))

funcs = {stable(k): (b, [dict(f, symbol=stable(f["symbol"])) for f in fields])
         for k, (b, fields) in funcs.items()}
name, = funcs
ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
loc = sec[".data.rel.ro"]["offset"] - sec[".data.rel.ro"]["address"]
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
s, parent = 0x5612de0, 0x52e9950
ops = {i.address-parent: (i.mnemonic, i.op_str) for i in decoder.disasm(data(parent), parent)}
check(ops[932] == ("mov","rsi, r12") and ops[935] == ("mov","rdx, r13")
      and ops[938] == ("call",hex(s)), "sequence")
for ptr, text in [(0x92a640,b"validator"),(0x935ee7,b"Address"),(0x454310,b"last_epoch_round")]:
    check(elf[ro+ptr:ro+ptr+len(text)] == text, text)
expected = [0x57ce100,0x57ceba0,0x92a640,0x57cf860,0x935ee7,0x52f7bf0,0x454310,0x57cf860,0x57d00b0]
body, fields = funcs[name]
diff = compare(body, data(0x27716f0), fields)["non_relocation_difference_offsets"]
check(diff == [132,206] and (body[132],body[206]) == (9,16), "withdrawal control")
print(hex(s), hex(parent), diff)
register(s, name, "validator then last_epoch_round", expected, dict(parent=parent, offset=938, control=diff))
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
