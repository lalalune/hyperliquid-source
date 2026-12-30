"""Bind clone widths to both allocation attempts and compare success predicates."""
import csv
import shutil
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
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-indexmap-grow-tags.json")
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
    ident = f"node115-indexmap-grow-tags-{s:x}"
    covered = any(w["start"] < ends[s] and s < w["end"] and w["id"] != ident for w in windows)
    check(all(r["width"] == 4 and r["addend"] == (12 if r["offset"]==20 else -4) and body[r["offset"]:r["offset"]+4] == bytes(4)
              for r in rel), rel)
    check(slots(dst, s, rel) == expected, key)
    result = compare(body, dst, rel)
    diff = result["non_relocation_difference_offsets"]
    check(not result["relocation_qualified"] and diff==[275,279,280],diff)
    a,b = branches(body),branches(dst)
    check([(x,z) for x,y,z in a]==[(x,z) for x,y,z in b],"destinations")
    check([(x,y,v) for (x,y,z),(_,v,_) in zip(a,b) if y!=v]==[(280,"jne","je")],"condition")
    for r in rel:
        bad=bytearray(dst)
        bad[r["offset"]] ^= 1
        check(slots(bad,s,rel)!=expected,"placement control")
    offset = len(archive_data)
    archive_data.extend(body)
    records.append(dict(start=s, end=ends[s], source_offset=offset, symbol=name, relocations=rel,
                        key=key, comparison=result, edges=expected, context=context, branches=branches(dst),
                        source_body_sha256=sha(body), target_body_sha256=sha(dst)))
    if covered:  # another packet registers this extent (an exact compiled match): keep the record, register no window
        return
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="vendored-crates",
                         label=f"unmatched same-extent candidate: IndexMap clone, growth predicate differs: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, capacity limit, allocation strides and clone delegate",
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
indexmap={path="idx297"}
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
    shutil.copytree("src/node115-risk-spot-hold-reserve/vendor/indexmap-2.7.1",p/"idx297")
    core = p/"idx297/src/map/core.rs"
    lines = core.read_text().splitlines(True)
    for n,needle in [(95,"fn clone("),(101,"fn clone_from("),(526,"fn reserve_entries<")]:
        check(needle in lines[n-1],needle)
        lines[n-1] = "#[inline(always)]\n"+lines[n-1]
    core.write_text("".join(lines))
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
        for k, (b, fields) in extract(obj, "8IndexMap").items():
            if len(b) != 441 or "8IndexMap" not in k:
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
check(len(funcs)==12, list(funcs))
rows = [
    (0x4ed0440,104,0x5b51ac0,0x4e4e020),
    (0x4ed0600,112,0x5b52100,0x4e4e8e0),
    (0x4ed1190,160,0x5b54240,0x4e4ea40),
    (0x4ed1520,56,0x5b52f70,0x4e4efb0),
    (0x4ed16e0,56,0x5b537a0,0x4e4f1e0),
    (0x4ed1ae0,56,0x5b539b0,0x4e4d760),
    (0x4ed1ca0,56,0x5b54790,0x4e4f980),
    (0x4ed1e60,160,0x5b534f0,0x4e4f770),
    (0x4ed2250,256,0x5b528b0,0x4e4ddb0),
    (0x4ed2410,120,0x5b52530,0x4e4f850),
    (0x4ed25d0,64,0x5b51ee0,0x4e4e0f0),
    (0x4ed29b0,48,0x5b540a0,0x4e4d890),
    (0x4ed2d90,96,0x5b52b10,0x4e501c0),
    (0x4ed2f50,96,0x5b518c0,0x4e4e470),
    (0x4ed3110,192,0x5b53180,0x4e500e0),
    (0x4ed32d0,152,0x5b515c0,0x4e4e7a0),
    (0x4ed3490,72,0x5b54a80,0x4e4f3e0),
    (0x4ed3650,112,0x5b53c40,0x4e4eee0),
]
growth = {i.address:i.mnemonic+" "+i.op_str for i in decoder.disasm(data(0x5963650),0x5963650)}
check(growth[0x5963682]=="mov r12d, 1" and growth[0x5963723]=="xor r12d, r12d"
      and growth[0x596372a]=="mov qword ptr [rbx], r12","tag stores")
for tag,src,dst in [(0,True,True),(1,False,False),(2,True,False),(257,True,False)]:
    check(((tag & 0xffffffff)!=1,(tag & 255)==0)==(src,dst),"tag control")
for s,width,clone,drop in rows:
    limit = (2**63-1)//width
    name, = [k for k,(body,_) in funcs.items() if int.from_bytes(body[130:138],"little")==limit]
    body,rel = funcs[name]
    dst = data(s)
    check(body[275:282].hex()=="837c243801754b" and dst[275:282].hex()=="807c243800744b","tag test")
    dec = list(decoder.disasm(dst,s))
    check([i.op_str for i in dec if i.op_str.startswith("r9d,")]==[f"r9d, {width:#x}"]*2,"stride")
    check(clone in ends and drop in ends and int.from_bytes(dst[130:138],"little")==limit,"capacity")
    expected = [0x649d620,0x649d610,0x4ecf350,clone,0x5963650,0x5963650,
                0x649e8e8,0x64df520,0x64df498,drop,0x63f0a50,0x64df4c0]
    print(hex(s),width,hex(clone),hex(drop), flush=True)
    register(s,name,f"{width}-byte bucket",expected,dict(width=width,limit=limit,
             source_branches=branches(body),unmatched=[275,279,280]))
print("registered", len(records), len(archive_data),
      sum(r["comparison"]["raw_equal_bytes"] for r in records),
      sum(r["comparison"]["equal_non_relocation_bytes"] for r in records), flush=True)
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
