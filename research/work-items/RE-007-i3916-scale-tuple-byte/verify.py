"""Test the scale tuple, byte visitor and optional scalar result."""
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
shard = Path("research/byte-windows/risk-scale-tuple-byte.json")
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


def matches(w, dst):
    """Does the window of another packet agree with these target bytes outside its relocations?"""
    begin, rel = w["source"].get("offset", 0), []
    if w.get("relocations"):
        rel = json.loads(Path(w["relocations"]["path"]).read_bytes())
        for step in w["relocations"]["pointer"]:
            rel = rel[step]
    body = Path(w["source"]["path"]).read_bytes()[begin:begin+w["source"].get("length", len(dst))]
    return compare(body, dst, rel)["relocation_qualified"]


def register(s, name, key, expected, context):
    body, rel = funcs[name]
    dst = data(s)
    ident = f"node115-scale-tuple-byte-{s:x}"
    others = [w for w in windows if w["start"] < ends[s] and s < w["end"] and w["id"] != ident]
    check(all((w["start"], w["end"]) == (s, ends[s]) and matches(w, dst) for w in others), hex(s))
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
    if others:  # another packet registers this complete body: keep the record, add no second window
        return
    selected.append(dict(id=ident, target="node115", component="risk",
                         label=f"Rate U8Deserializer: {key}",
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

with tempfile.TemporaryDirectory(dir="work") as folder:
    p = Path(folder)
    (p / "src").mkdir()
    (p / "src/main.rs").write_bytes((here / "probe.rs").read_bytes())
    (p / "Cargo.lock").write_bytes((here / "Cargo.lock").read_bytes())
    (p / "Cargo.toml").write_text(manifest)
    triple = "x86_64-unknown-linux-gnu"
    subprocess.run(["cargo", "+1.95.0", "rustc", "--target", triple, "--manifest-path", str(p / "Cargo.toml"),
                    "--offline", "--locked", "--release", "--quiet", "--",
                    "-Csave-temps", "-Clinker=true"], check=True,
                   env=dict(os.environ, RUSTFLAGS="-Csymbol-mangling-version=v0", CARGO_INCREMENTAL="0",
                            CARGO_TARGET_DIR=str((p / "target").resolve())))
    for obj in (p / "target" / triple / "release/deps").glob("app-*.app.*rcgu.o"):
        for k, (b, fields) in extract(obj, "Rate").items():
            if len(b) != 166:
                continue
            raw = obj.read_bytes()
            check(b"tuple struct UsdcNtlScaleSerde" in raw and "14U8Deserializer" in k, "description")
            check([x["offset"] for x in fields] == [35,57,79,91,106], "fields")
            for j, text in [(1,"Unexpected"), (2,"Expected"), (4,"custom")]:
                check(text in fields[j]["symbol"], text)
            funcs[k] = b, fields
from map_probe_symbols import portable_name
def stable(symbol):
    if re.fullmatch(r"anon\.[0-9a-f]{32}\.[0-9]+(?:\.llvm\.[0-9]+)?", symbol):
        return "anon." + symbol.split(".")[2]
    return re.sub(r"\.Lanon\.[a-f0-9]{32}\.", ".Lanon.", portable_name(symbol))

funcs = {stable(k): (b, [dict(f, symbol=stable(f["symbol"])) for f in fields])
         for k, (b, fields) in funcs.items()}
name, = funcs
ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
loc = sec[".data.rel.ro"]["offset"] - sec[".data.rel.ro"]["address"]
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
rows = [
    (0x25df300, 0x233f930, 0x6431fb0, 0x25ebcc0, 0x2d49fb0, 0x18be120),
    (0x46a79a0, 0x3b6d680, 0x6490610, 0x46de1d0, 0x452a050, 0x3046740),
    (0x50bee80, 0x4e17120, 0x64a0180, 0x50d9400, 0x57a6f70, 0x4892290),
]
body, fields = funcs[name]
check(relative[0x64dfed0] == 0x5c4f380, "Unexpected")
check(b"invalid type" in elf[ro+0x44f07a:ro+0x44f07a+30], "format")
for j, (a, parent, table, fmt, display, custom) in enumerate(rows):
    caller = {i.address-parent: (i.mnemonic, i.op_str) for i in decoder.disasm(data(parent), parent)}
    check(ends[parent]-parent == 160 and caller[74] == ("call", hex(a)), "U8 caller")
    check(relative[table+24] == fmt and ends[fmt]-fmt == 25, "expected formatter")
    ptr = fmt+18+struct.unpack_from("<i", data(fmt), 14)[0]
    check(int.from_bytes(data(fmt)[19:23], "little") == 30 and
          elf[ro+ptr:ro+ptr+30] == b"tuple struct UsdcNtlScaleSerde", "description")
    check(data(display) == data(0x57a6f70) and ends[custom]-custom == 154, "formatting")
    expected = [table, 0x64dfed0, display, 0x44f07a, custom]
    check(caller[27] == ("mov", "byte ptr [rdi], 9") and caller[79] ==
          ("cmp", "byte ptr [rsp], 9"), "caller tags")
    check(caller[94] == ("mov", "qword ptr [rbx + 8], 1"), "present")
    ops = {i.address-a: (i.mnemonic, i.op_str) for i in decoder.disasm(data(a), a)}
    check(ops[110] == ("cmp", "byte ptr [rsp + 0x18], 9") and
          ops[115] == ("jne", hex(a+140)), "tag split")
    check(ops[123] == ("movsd", "qword ptr [rbx + 8], xmm0"), "scalar")
    check(ops[150] == ("movups", "xmmword ptr [rbx + 0x10], xmm1") and
          ops[154] == ("movups", "xmmword ptr [rbx], xmm0"), "error")
    other = rows[(j+1)%3][0]
    diff = [i for i, pair in enumerate(zip(slots(data(other), other, fields), expected))
            if pair[0] != pair[1]]
    check(compare(body, data(other), fields)["relocation_qualified"] and diff == [0,2,4], diff)
    print(hex(a), hex(parent), hex(table), hex(fmt))
    register(a, name, f"caller {hex(parent)}", expected,
             dict(caller=parent, formatter=fmt, literal=ptr, twin=other))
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
