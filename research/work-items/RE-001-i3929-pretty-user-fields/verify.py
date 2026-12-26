"""Check the two pretty JSON user-list keys with a swapped length control."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['spot_dusting_opted_out_users 28 0x5c8', 'non_circulating_users 21 0x100', 'registered 2 402 344 338']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-pretty-user-fields.json")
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
    ident = f"node115-pretty-user-fields-{s:x}"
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
                         label=f"Pretty JSON field: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and key",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


manifest = """
[package]
name = "pretty_fields"
version = "0.0.0"
edition = "2021"
publish = false
license = "MIT"

[workspace]

[features]
drop_by_reference = []

[dependencies]
serde = {version="1.0.229", features=["derive"]}
serde_json = { version = "1.0.154", features = ["raw_value", "unbounded_depth"] }

[patch.crates-io]
quote = { path = "../../src/node-runtime/vendor/quote-1.0.47" }
syn = { path = "../../src/node-runtime/vendor/syn-3.0.10" }
proc-macro2 = { path = "../../src/node-runtime/vendor/proc-macro2-1.0.107" }
unicode-ident = { path = "../../src/node-runtime/vendor/unicode-ident-1.0.27" }
itoa = { path = "../../src/node-runtime/vendor/itoa-1.0.19" }
memchr = { path = "../../src/node-runtime/vendor/memchr-2.8.3" }
serde = { path = "../../src/node-runtime/vendor/serde-1.0.229" }
serde_core = { path = "../../src/node-runtime/vendor/serde_core-1.0.229" }
serde_derive = { path = "../../src/node-runtime/vendor/serde_derive-1.0.229" }
serde_json = { path = "../../src/node-runtime/vendor/serde_json-1.0.154" }
zmij = { path = "../../src/node-runtime/vendor/zmij-1.0.23" }

[profile.release]
opt-level = 3
overflow-checks = true
lto = "thin"
codegen-units = 16
"""
funcs = {}
keys = {}
with tempfile.TemporaryDirectory(dir="work") as folder:
    p = Path(folder)
    (p / "src").mkdir()
    (p / "src/main.rs").write_bytes((here / "probe.rs").read_bytes())
    (p / "Cargo.toml").write_text(manifest)
    (p / "Cargo.lock").write_bytes((here / "Cargo.lock").read_bytes())
    triple = "x86_64-unknown-linux-gnu"
    subprocess.run(["cargo", "+1.95.0", "rustc", "--target", triple, "--manifest-path", str(p / "Cargo.toml"),
                    "--offline", "--locked", "--release", "--quiet", "--", "-Csave-temps", "-Clinker=true"],
                   check=True, env=dict(os.environ, CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str((p / "target").resolve())))
    for obj in (p / "target" / triple / "release/deps").glob("pretty_fields-*.pretty_fields.*rcgu.o"):
        for k, (body, fields) in extract(obj, "5field17h|5other17h").items():
            if len(body) != 201:
                continue
            raw = obj.read_bytes()
            key, = [x for x in sections(raw) if x["name"] == fields[0]["symbol"]]
            text = raw[key["offset"]:key["offset"]+key["size"]]
            check(body[28] == len(text), text)
            def stable(label):
                label = re.sub(r"17h[0-9a-f]{16}E", "E", label)
                label = re.sub(r"\.llvm\.[0-9]+$", "", label)
                return re.sub(r"\.Lanon\.[a-f0-9]{32}\.", ".Lanon.", label)
            check(stable(k) not in funcs, k)
            funcs[stable(k)] = (body, [dict(f, symbol=stable(f["symbol"])) for f in fields])
            keys[text.decode()] = stable(k)
check(len(keys) == 2, keys)
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
check(relative[0x64e0b08] == 0x5c54800 and relative[0x64df730] == 0x1680e60, "calls")
ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
loc = sec[".data.rel.ro"]["offset"] - sec[".data.rel.ro"]["address"]
for key, parent, site, offset, s, expected in [
        ("spot_dusting_opted_out_users", 0x22e6ba0, 0x22e6d8c, 0x5c8, 0x2338870,
         [0x5eacb2, 0x26077c0, 0x254fa00, 0x64e0b08, 0x5f2167, 0x6433bb0, 0x64df730, 0x231e050]),
        ("non_circulating_users", 0x5a288f0, 0x5a28b1f, 0x100, 0x5aad180,
         [0x93a326, 0x510d230, 0x5062510, 0x64e0b08, 0x91c251, 0x64a1eb8, 0x64df730, 0x5963a10])]:
    ops = {i.address: (i.mnemonic, i.op_str) for p in (parent, s) for i in decoder.disasm(data(p), p)}
    check(ops[site-10] == ("lea", f"rsi, [rbx + {offset:#x}]"), parent)
    check(ops[site-3] == ("mov", "rdi, rsp") and ops[site] == ("call", hex(s)), site)
    check(ops[s+70] == ("mov", "word ptr [rax + rsi], 0x203a"), "colon and space")
    check(ops[s+84] == ("mov", "rdi, r14") and ops[s+87] == ("mov", "rsi, rbx"), "value ABI")
    at = ro+expected[0]
    check(elf[at:at+len(key)] == key.encode(), key)
    msg = ro+expected[4]
    check(elf[msg:msg+40] == b"internal error: entered unreachable code", msg)
    point = expected[5]
    start = ro+relative[point]
    length, line, column = struct.unpack_from("<QII", elf, loc+point+8)
    check(elf[start:start+length].endswith(b"serde_json/src/ser.rs") and (line, column) == (664, 42), point)
    other, = [funcs[n] for t, n in keys.items() if t != key]
    check(compare(other[0], data(s), other[1])["non_relocation_difference_offsets"] == [28], key)
    print(key, len(key), hex(offset))
    register(s, keys[key], key, expected, dict(parent=parent, call=site, value=offset, swap=[28]))
print("registered", len(records), len(archive_data),
      sum(r["comparison"]["raw_equal_bytes"] for r in records),
      sum(r["comparison"]["equal_non_relocation_bytes"] for r in records))
# ThinLTO may give both imported panic constants a different module ID.
# Keep the original artifact, including its ordinals and sharing pattern.
pinned = evidence.read_bytes()
check(sha(pinned) == "c7aafba65d09e023109ced4c32b7fd0f286859c7af78681c2e05070b96666c40", evidence)
def module_id(rows):
    ids = set()
    for row in rows:
        for slot, ordinal in ((4, 9), (5, 11)):
            symbol = row["relocations"][slot]["symbol"]
            match = re.fullmatch(r"anon\.([0-9a-f]{32})\.(\d+)", symbol)
            check(match and match[2] == str(ordinal), symbol)
            ids.add(match[1])
    check(len(ids) == 1, ids)
    return ids.pop()


old_id = module_id(json.loads(pinned)["records"])
new_id = module_id(records)
for row in records:
    for slot in (4, 5):
        field = row["relocations"][slot]
        field["symbol"] = field["symbol"].replace(new_id, old_id)
check(encode(dict(target_sha256=sha(elf), records=records)) == pinned, evidence)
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
