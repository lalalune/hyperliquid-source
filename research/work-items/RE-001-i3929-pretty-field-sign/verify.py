"""Compare the signed and unsigned field delegates and their callers."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x37ba570 pma 0x41d5380 1', '0x44f43f0 o 0x37be790 2', 'compared 2 registered 1 386 326 322']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-pretty-field-sign.json")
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
# Compared here, registered by RE-001-pretty-pma-37ba570.
owners = {0x37ba570: "node115-pretty-pma-37ba570-writer"}
archive_data = bytearray()


def register(s, name, key, expected, context):
    body, rel = funcs[name]
    dst = data(s)
    ident = owners.get(s, f"node115-pretty-field-sign-{s:x}")
    overlap = [w for w in windows if w["start"] < ends[s] and s < w["end"]]
    check(all(w["id"] == ident for w in overlap), hex(s))
    if s in owners:
        check([(w["start"], w["end"], w["target_body_sha256"]) for w in overlap] == [(s, ends[s], sha(dst))], ident)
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
    if s in owners:
        return
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="vendored-crates",
                         label=f"Pretty JSON field: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and integer writer",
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
serde_json={version="=1.0.154",features=["raw_value","unbounded_depth"]}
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
serde_json={path="json"}
itoa = { path = "../../src/node-runtime/vendor/itoa-1.0.19" }
memchr = { path = "../../src/node-runtime/vendor/memchr-2.8.3" }
zmij = { path = "../../src/node-runtime/vendor/zmij-1.0.23" }
"""
funcs = {}
with tempfile.TemporaryDirectory(dir="work") as folder:
    p = Path(folder)
    src = p / "json/src"
    shutil.copytree("src/node-runtime/vendor/serde_json-1.0.154", p / "json")
    for packet in ("pretty-force-epoch", "pretty-nonce"):
        profile = here.parent / ("RE-005-i3912-" + packet) / "profile.py"
        subprocess.run([sys.executable, str(profile), str(src), "ordinary"], check=True)
    # Use the same outlined write_all implementation for signed integers.
    src = src / 'ser.rs'
    text=src.read_text()
    start=text.index('    fn serialize_i64(self')
    end=text.index('    fn serialize_i128',start)
    u=text.index('    fn serialize_u64(self')
    v=text.index('    fn serialize_u128',u)
    src.write_text(text[:start]+text[u:v].replace('u64','i64')+text[end:])
    (p / "src").mkdir()
    (p / "src/main.rs").write_bytes((here / "probe.rs").read_bytes())
    (p / "Cargo.lock").write_bytes((here / "Cargo.lock").read_bytes())
    (p / "Cargo.toml").write_text(manifest)
    triple = "x86_64-unknown-linux-gnu"
    subprocess.run(["cargo", "+1.95.0", "rustc", "--target", triple, "--manifest-path", str(p / "Cargo.toml"),
                    "--offline", "--locked", "--release", "--quiet", "--",
                    "-Ccodegen-units=2", "-Cllvm-args=-inlinehint-threshold=225", "-Csave-temps", "-Clinker=true"], check=True,
                   env=dict(os.environ, RUSTFLAGS="-Csymbol-mangling-version=v0", CARGO_INCREMENTAL="0",
                            CARGO_TARGET_DIR=str((p / "target").resolve())))
    for obj in (p / "target" / triple / "release/deps").glob("app-*.app.*rcgu.o"):
        for k, (b, fields) in extract(obj, "3app").items():
            if len(b) != 193 or not k.endswith(("3pma", "9ownership")):
                continue
            funcs[k] = b, fields
from map_probe_symbols import portable_name
def stable(symbol):
    if re.fullmatch(r"anon\.[0-9a-f]{32}\.[0-9]+(?:\.llvm\.[0-9]+)?", symbol):
        return "anon." + symbol.split(".")[2]
    # LLVM names anonymous sections with a module-specific digest.
    # Preserve the section class and ordinal, including distinct keys.
    symbol = re.sub(r"(?<=\.Lanon\.)[0-9a-f]{32}(?=\.[0-9]+$)", "#", symbol)
    return portable_name(symbol)

funcs = {stable(k): (b, [dict(f, symbol=stable(f["symbol"])) for f in fields])
         for k, (b, fields) in funcs.items()}

ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
loc = sec[".data.rel.ro"]["offset"] - sec[".data.rel.ro"]["address"]
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
rows = [(0x37ba570, "3pma", b"pma", 0x79c5d0, 0x41d5380, [0x3699620], 473),
        (0x44f43f0, "9ownership", b"o", 0x7d0929, 0x37be790, [0x4499740, 0x449a510], 685)]
for s, label, key, ptr, writer, parents, off in rows:
    name, = [k for k in funcs if k.endswith(label)]
    body, fields = funcs[name]
    for parent in parents:
        calls = [i.address-parent for i in decoder.disasm(data(parent), parent)
                 if i.mnemonic == "call" and i.op_str == hex(s)]
        check(calls == [off], "parent")
    check(elf[ro+ptr:ro+ptr+len(key)] == key and data(s)[28] == len(key), key)
    check(("write_i64" if key == b"pma" else "write_u64") in fields[2]["symbol"], "scalar")
    check(ends[writer]-writer == (474 if key == b"pma" else 434), "writer extent")
    check(relative[0x64e0b08] == 0x5c54800, "error")
    expected = [ptr, 0x4713ba0, writer, 0x64e0b08, 0x7db8e6, 0x6493ad0, 0x64df730, 0x43bd910]
    other = rows[1][0] if key == b"pma" else rows[0][0]
    diff = compare(body, data(other), fields)["non_relocation_difference_offsets"]
    check(diff == [28], diff)
    print(hex(s), key.decode(), hex(writer), len(parents))
    register(s, name, key.decode(), expected, dict(parents=parents, offset=off, control=diff))
print("compared", len(records), "registered", len(selected), len(archive_data),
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
