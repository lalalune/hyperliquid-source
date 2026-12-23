"""Check the two-element MessagePack writer against the registered referral stats writer."""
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


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
import subprocess
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-referral-stats-pair.json")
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
    ident = f"node115-referral-stats-pair-{s:x}"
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
    records.append(dict(start=s, end=ends[s], source_offset=offset, symbol=symbols[name], relocations=rel,
                        key=key, comparison=result, edges=expected, context=context, branches=branches(dst),
                        source_body_sha256=sha(body), target_body_sha256=sha(dst)))
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="vendored-crates",
                         label=f"MessagePack pair: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, three calls and a checked stats writer",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


manifest = """
[workspace]
members=["lib","app","g2","types","amount"]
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
funcs = {}
symbols = {}
base = here.parent / "RE-002-node115-p19-l1map-rmp-encoders/harness"
stats = here.parent / "RE-006-i3921-referrer-cum-stats-rmp/harness"
with tempfile.TemporaryDirectory(dir="work") as folder:
    p = Path(folder)
    for crate in ("g2", "lib", "app"):
        shutil.copytree(base / crate, p / crate)
    # 006d790953 moved the shared p19 harness to rmp 0.8.15; this packet was
    # built and locked with 0.8.14, so pin the copied crates back to it.
    for crate in ("g2", "lib", "app"):
        toml = p / crate / "Cargo.toml"
        text = toml.read_text()
        check(text.count('version = "=0.8.15"') <= 1, crate + " rmp pin")
        toml.write_text(text.replace('version = "=0.8.15"', 'version = "=0.8.14"'))
    for crate in ("types", "amount"):
        shutil.copytree(stats / crate, p / crate)
    app = p / "app/Cargo.toml"
    app.write_text(app.read_text().split("[dependencies.tikv")[0] +
                   '[dependencies.p19_g2]\npath="../g2"\n')
    (p / "app/src/main.rs").write_bytes((here / "probe.rs").read_bytes())
    with (p / "g2/Cargo.toml").open("a") as out:
        out.write('\n[dependencies.referral_types]\npath="../types"\n')
    source = p / "g2/src/lib.rs"
    source.write_text(source.read_text().replace("(u64, SideMap)", "(u64, referral_types::ReferrerCumStats)"))
    (p / "Cargo.toml").write_text(manifest)
    (p / "Cargo.lock").write_bytes((here / "Cargo.lock").read_bytes())
    triple = "x86_64-unknown-linux-gnu"
    subprocess.run(["cargo", "+1.95.0", "rustc", "-p", "p19_app", "--target", triple,
                    "--manifest-path", str(p / "Cargo.toml"), "--offline", "--locked", "--release",
                    "--quiet", "--", "-Cllvm-args=-inline-threshold=275", "-Clinker=true"],
                   check=True, env=dict(os.environ, RUSTFLAGS="-Csave-temps", CARGO_INCREMENTAL="0",
                                        CARGO_TARGET_DIR=str((p / "target").resolve())))
    for obj in (p / "target" / triple / "release/deps").glob("p19_app-*.p19_g2-*.rcgu.o"):
        for k, (body, fields) in extract(obj, "T0.*T1").items():
            if len(body) != 291 or len(fields) != 5:
                continue
            def stable(label):
                return re.sub(r"17h[0-9a-f]{16}E", "E", label)
            for role in ("ReferrerCumStats", "p19_lib..W2b"):
                if role in fields[2]["symbol"]:
                    check(role not in funcs, role)
                    symbols[role] = stable(k)
                    funcs[role] = body, [dict(f, symbol=stable(f["symbol"])) for f in fields]

s = 0x2292b00
role = "ReferrerCumStats"
body, fields = funcs[role]
other, control = funcs["p19_lib..W2b"]
check(body == other and control[2]["symbol"] != fields[2]["symbol"], "type control")
expected = [0x25e7c10, 0x25e9f10, 0x273b790, 0x22999e0, 0x231e050]
peers = ["node115-w20-rmp-serde-a-25e7c10", "node115-w20-rmp-serde-a-25e9f10",
         "node115-fees-i3921-referrer-cum-stats-rmp-273b790",
         "node115-w4-thinlto-vendored-crates-22999e0", "node115-coll-w12-231e050"]
for dst, ident, field, fragment in zip(expected, peers, fields,
        ["write_array_len", "write_uint", role, "SerializeTuple", "do_reserve_and_handle"]):
    check(fragment in field["symbol"], fragment)
    check(any(w["id"] == ident and w["start"] == dst and w["end"] == ends[dst] for w in windows), ident)
calls = [0x22230de, 0x2243e0b, 0x2243ea5]
ops = {i.address: (i.mnemonic, i.op_str) for p in (0x2222ea0, 0x2243ca0, s)
       for i in decoder.disasm(data(p), p)}
check(all(ops[c] == ("call", hex(s)) for c in calls), calls)
check(ops[s+49] == ("mov", "edx, 2") and ops[s+92] == ("mov", "byte ptr [rax + rsi], 0x92"), "pair")
check(ops[s+103] == ("mov", "rdx, qword ptr [r12]") and ops[s+136] == ("mov", "rsi, r15"), "arguments")
register(s, role, "unsigned key and stats", expected, dict(calls=calls, peers=peers, alternate=control[2]["symbol"]))
print("pair", hex(s), len(calls), len(peers))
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
