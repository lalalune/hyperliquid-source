"""Check the 64-byte tree collection and iterator cleanup."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x516aa80 BTreeMap from deque', '0x5ba10e0 Vec from tree', '0x5255110 tree IntoIter cleanup', 'registered 3 1247 1119 1107']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-tree-roundtrip64.json")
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
    ident = f"node115-tree-roundtrip64-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-alloc",
                         label=f"alloc: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, row width and iterator edges",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))



def stable(label):
    label = re.sub(r"17h[0-9a-f]{16}E", "E", label)
    label = re.sub(r"\.llvm\.[0-9]+$", "", label)
    return re.sub(r"^anon\.[0-9a-f]{32}\.", "anon.", label)


ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
loc = sec[".data.rel.ro"]["offset"] - sec[".data.rel.ro"]["address"]
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
base = here.parent / "RE-002-node115-alloc-p03-row-layouts/src/lib.rs"
jem = here.parent / "RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs"
funcs = {}
with tempfile.TemporaryDirectory(dir="work") as folder:
    p = Path(folder)
    src = base.read_text().split("rows! { nested:")[0]
    src = src.replace("../../RE-001-node115-alt-l1map-rows", str((here.parent / "RE-001-node115-alt-l1map-rows").resolve()))
    src = src.replace("pub fn $name", "#[inline(never)] pub fn $name")
    src += "rows! { nested: u64 => Pair<L1Map<u64,[u64;3]>,BTreeMap<Address,String>>; }\n"
    (p / "main.rs").write_text(src)
    rust = ["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "-Copt-level=3",
            "-Coverflow-checks=yes", "--out-dir", str(p)]
    subprocess.run(rust + ["--edition=2021", "--crate-name=tikv_jemallocator", "--crate-type=rlib", str(jem)], check=True)
    (p / "use.rs").write_text("fn main(){l1map_library::nested()}\n")
    rust += ["--edition=2024", "-Ccodegen-units=16", "-Csave-temps"]
    subprocess.run(rust + ["--crate-name=l1map_library", "--crate-type=rlib", "-Clinker-plugin-lto",
                           "-Cembed-bitcode=yes", "-Crelocation-model=pic", "--extern",
                           f"tikv_jemallocator={p}/libtikv_jemallocator.rlib", "-Awarnings", str(p/"main.rs")], check=True)
    subprocess.run(rust + ["--crate-name=app", "--crate-type=bin", "-Clinker=true", "-Clto=thin",
                           "--extern", f"l1map_library={p}/libl1map_library.rlib",
                           "-L", f"dependency={p}", str(p/"use.rs")], check=True)
    for obj in p.glob("app.l1map_library.*rcgu.o"):
        for name, (body, fields) in extract(obj, "9from_iter|IntoIter").items():
            if len(body) in (423, 704, 120):
                funcs[stable(name)] = body, [dict(f, symbol=stable(f["symbol"])) for f in fields]
tree, vec, cleanup = 0x516aa80, 0x5ba10e0, 0x5255110
edges = {
    tree: [0x5b86610, 0x64df480, 0x4ca84c0, 0x64df4a0, 0x53e74d0, 0x64df490, 0x64ebab0,
           0x51b5710, 0x64df4c0, 0x51b5710, 0x63f0a50, 0x64df4c0],
    vec: [0x64df498, 0x64df480, 0x51e62a0, 0x51e62a0, 0x51c68d0, 0x51e62a0, 0x5963a10,
          cleanup, 0x64df4c0, cleanup, 0x64df4c0, 0x51be580, 0x64df4c0, 0x5b103a0, cleanup, 0x63f0a50, 0x64df4c0],
    cleanup: [0x51e62a0, 0x51c68d0, 0x51e62a0, 0x51be580, 0x63f0a50, 0x64df4c0],
}
ops = {i.address: i for p in (tree, vec, cleanup, 0x4dc6230, 0x4de3f20) for i in decoder.disasm(data(p), p)}
check([relative[x] for x in (0x64df498, 0x64df480, 0x64df4a0, 0x64df490, 0x64ebab0)]
      == [0x141e264, 0x6355830, 0x635de30, 0x141e251, 0x4f3df30], "slots")
check(ops[tree+103].op_str == "edi, 0x2d0" and ops[0x5ba1105].op_str == "rsi, 6", "node")
check(ops[0x5ba121f].operands[-1].imm == ops[cleanup+48].operands[-1].imm == 56, "value")
for s, label, sites in [(tree, "BTreeMap from deque", [0x4dc6364]),
                        (vec, "Vec from tree", [0x4dc62d3, 0x4de4058]),
                        (cleanup, "tree IntoIter cleanup", [0x5ba133c, 0x5ba1358, 0x5ba138d])]:
    for site in sites:
        check(ops[site].mnemonic == "call" and ops[site].op_str == hex(s), site)
    (name,) = [k for k, v in funcs.items() if len(v[0]) == len(data(s))]
    for target in edges[s]:
        if target == 0x63f0a50:
            check(sec[".plt"]["address"] <= target < sec[".plt"]["address"]+sec[".plt"]["size"], "unwind")
        else:
            check(relative.get(target, target) in ends, hex(target))
    register(s, name, label, edges[s], dict(sites=sites))
    print(hex(s), label)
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
