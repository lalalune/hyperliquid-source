"""Compare cursor cleanup with five row layouts on normal and unwind paths."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x59d0380 0x51dcbd0 0x5959460 104 32 32 3', '0x59d1730 0x51df460 0x59450b0 56 8 32 1', '0x59d3ab0 0x51e11e0 0x594ed40 56 24 96 3', '0x59d3e10 0x51db960 0x5948320 56 24 16 3', '0x59d4740 0x51e78c0 0x594ec90 56 24 112 3', '0x59d48f0 0x51e11e0 0x594fa50 56 24 96 3', '0x59d52b0 0x51e78c0 0x594f8b0 56 24 112 3', 'registered 7 2951 2790 2755']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-cursor-row-guards.json")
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
    ident = f"node115-cursor-row-guards-{s:x}"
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
                         label=f"Cursor guard: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and nested release",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


with tempfile.TemporaryDirectory(dir="work") as folder:
    p = Path(folder)
    (p / "probe.rs").write_bytes((here / "probe.rs").read_bytes())
    subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                    "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0",
                    "-Clto=thin", "-Ccodegen-units=16", "-Cllvm-args=-inline-threshold=450",
                    "-Cllvm-args=-rotation-max-header-size=2","-Cllvm-args=-likely-branch-weight=2", "-Csave-temps", "-Clinker=true",
                    "--out-dir", str(p), str(p / "probe.rs")], check=True)
    funcs = {}
    for obj in p.glob("probe.probe.*rcgu.o"):
        for k,(b,r) in extract(obj,"6Cursor").items():
            if len(b) in (417,433) and "4Drop4drop" in k:
                funcs[k]=b,r
from map_probe_symbols import portable_name
def stable(symbol):
    if re.fullmatch(r"anon\.[0-9a-f]{32}\.[0-9]+(?:\.llvm\.[0-9]+)?", symbol):
        return "anon." + symbol.split(".")[2]
    return portable_name(symbol)

funcs = {stable(k): (b, [dict(f, symbol=stable(f["symbol"])) for f in fields])
         for k, (b, fields) in funcs.items()}
check(len(funcs)==5,list(funcs))
free,panic = 0x64df4a0,0x64df4c0
rows = [
    (0x59d0380,0x51dcbd0,0x5959460,"4Wide",32,32,[(0x4c2e5c0,14),(0x5ad83e0,178),(0x5ad83e0,333)]),
    (0x59d1730,0x51df460,0x59450b0,"5Early",8,32,[(0x4c2ec30,14)]),
    (0x59d3ab0,0x51e11e0,0x594ed40,"RowKjc_",24,96,[(0x4c31ce0,14),(0x5adeba0,178),(0x5adeba0,333)]),
    (0x59d3e10,0x51db960,0x5948320,"RowKj2_",24,16,[(0x4c30140,14),(0x5ad7640,178),(0x5ad7640,333)]),
    (0x59d4740,0x51e78c0,0x594ec90,"RowKje_",24,112,[(0x4c31af0,14),(0x5ad92c0,178),(0x5ad92c0,333)]),
    (0x59d48f0,0x51e11e0,0x594fa50,"RowKjc_",24,96,[(0x4c32880,14),(0x5ad4220,178),(0x5ad4220,333)]),
    (0x59d52b0,0x51e78c0,0x594f8b0,"RowKje_",24,112,[(0x4c326e0,14),(0x5adab30,178),(0x5adab30,333)]),
]
for s,step,item,marker,field,width,callers in rows:
    name, = [k for k in funcs if marker in k]
    for parent,offset in callers:
        ops = {i.address-parent:i for i in decoder.disasm(data(parent),parent)}
        check(ops[offset].mnemonic=="call" and ops[offset].op_str==hex(s),"caller")
    dec = {i.address-s:i for i in decoder.disasm(data(s),s)}
    nested = {i.address-item:i for i in decoder.disasm(data(item),item)}
    stride = 104 if field==32 else 56
    extra = 16 if width==96 else 0
    check(dec[125].disp==field and dec[117].operands[2].imm==stride,"row")
    for at in (297+extra,391+extra):
        check(dec[at].operands[2].imm==stride,"release")
    check(nested[150].op_str==dec[262+extra].op_str==hex(step),"tree")
    check(dec[364+extra].op_str==hex(item),"landing")
    if width==96:
        check(nested[22].op_str=="rax, 5" and nested[26].op_str=="rsi, [rax + rax*2]","96")
    elif width==112:
        check(nested[22].op_str=="rsi, rax, 0x70","112")
    else:
        check(1<<nested[22].operands[1].imm==width,"small")
    for k,(b,r) in funcs.items():
        if k!=name and len(b)==len(data(s)):
            check(not compare(b,data(s),r)["relocation_qualified"],"other layout")
    print(hex(s),hex(step),hex(item),stride,field,width,len(callers))
    register(s,name,f"{stride} row, field {field}, entry {width}",[free,step,free,item,free,0x63f0a50,panic],
             dict(callers=callers,stride=stride,field=field,width=width))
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
