"""Bind P and b to their optional MessagePack value paths."""
import csv
import os
import re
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x260dd10 0x25dbb90 P 0x25e9f10', '0x44fc950 0x4499aa0 P 0x3d51450', '0x520c580 0x5194630 P 0x57cfd20', '0x260f310 0x25dca10 b 0x2d44520', 'registered 4 1225 1166 1161']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-rmp-option-paths.json")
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
    ident = f"node115-rmp-option-paths-{s:x}"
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
                         label=f"MessagePack optional field: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, parent load and optional value delegate",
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
chrono={version="=0.4.38",default-features=false, features=["serde"]}
hashbrown = { version = "=0.15.2", default-features = false, features = ["allocator-api2","inline-more","equivalent","raw-entry"] }
indexmap={version="=2.7.1",features=["serde"]}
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
serde_json = { path = "../../src/node-runtime/vendor/serde_json-1.0.154" }
itoa = { path = "../../src/node-runtime/vendor/itoa-1.0.19" }
memchr = { path = "../../src/node-runtime/vendor/memchr-2.8.3" }
zmij = { path = "../../src/node-runtime/vendor/zmij-1.0.23" }
chrono={path="../../src/node115-base/vendor/chrono-0.4.38"}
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
                    "-Cllvm-args=-inline-threshold=450", "-Csave-temps", "-Clinker=true"], check=True,
                   env=dict(os.environ, RUSTFLAGS="-Csymbol-mangling-version=v0", CARGO_INCREMENTAL="0",
                            CARGO_TARGET_DIR=str((p / "target").resolve())))
    for obj in (p / "target" / triple / "release/deps").glob("app-*.app.*rcgu.o"):
        for k, (b, fields) in extract(obj, "field_").items():
            if len(b) not in (316,265,322) or "field_" not in k:
                continue
            funcs[k] = b, fields
from map_probe_symbols import portable_name
def stable(symbol):
    if re.fullmatch(r"anon\.[0-9a-f]{32}\.[0-9]+(?:\.llvm\.[0-9]+)?", symbol):
        return "anon." + symbol.split(".")[2]
    symbol = re.sub(r"(?<=\.Lanon\.)[0-9a-f]{32}(?=\.[0-9]+$)", "#", symbol)
    return re.sub(r"\.llvm\.[0-9]+$", "", portable_name(symbol))

funcs = {stable(k): (b, [dict(f, symbol=stable(f["symbol"])) for f in fields])
         for k, (b, fields) in funcs.items()}
check(len(funcs)==3,list(funcs))
rows = [
    (0x260dd10,0x25dbb90,682,"P",0x25e9f10,93,145),
    (0x44fc950,0x4499aa0,700,"P",0x3d51450,92,144),
    (0x520c580,0x5194630,677,"P",0x57cfd20,92,144),
    (0x260f310,0x25dca10,776,"b",0x2d44520,131,96),
]
for s,parent,call,key,target,edge,nil in rows:
    ops = {i.address-parent:i for i in decoder.disasm(data(parent),parent)}
    check(ops[call].mnemonic=="call" and ops[call].op_str==hex(s),"caller")
    name, = [k for k in funcs if len(funcs[k][0])==ends[s]-s]
    body,fields = funcs[name]
    dec = {i.address-s:i for i in decoder.disasm(data(s),s)}
    if key=="P":
        check(ops[call-20].op_str=="ecx, dword ptr [r15 + 0xdc]" and ops[call-5].op_str=="edx, 1","present")
        check(dec[edge-12].op_str=="edx, 1" and dec[edge-7].op_str=="edx, ecx","unsigned")
        mark,literal = (36,60) if edge==93 else (39,59)
    else:
        check(ops[764].op_str=="rdx, [r15 + 0x58]" and ops[764].mnemonic=="lea","borrow")
        check(dec[64].op_str=="rax, qword ptr [rdx]" and dec[67].mnemonic=="jno","niche")
        mark,literal = 27,51
    check(dec[mark].operands[1].imm==161 and dec[literal].operands[1].imm==ord(key),"fixstr")
    check(dec[nil].operands[1].imm==192 and dec[edge].op_str==hex(target),"value")
    growth = {0x44fc950:0x43bd910,0x520c580:0x5963a10}.get(s,0x231e050)
    expected = [target]+[growth]*3
    wrong = bytearray(body)
    wrong[literal+dec[literal].size-1] ^= 32
    diff=compare(wrong,data(s),fields)["non_relocation_difference_offsets"]
    check(diff==[literal+dec[literal].size-1],diff)
    print(hex(s),hex(parent),key,hex(target))
    register(s,name,key,expected,dict(parent=parent,nil=nil,call=call,control=diff))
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
