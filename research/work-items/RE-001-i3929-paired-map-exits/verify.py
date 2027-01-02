"""Compare paired map fields on normal and unwind paths."""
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
shard = Path("research/byte-windows/foundation-paired-map-exits.json")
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
    ident = f"node115-paired-map-exits-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-core",
                         label=f"Paired map exits: {key}",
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
                    "-Clto=thin", "-Ccodegen-units=16", "-Cllvm-args=-inline-threshold=225",
                    "-Cllvm-args=-rotation-max-header-size=2", "-Csave-temps", "-Clinker=true",
                    "--out-dir", str(p), str(p / "probe.rs")], check=True)
    funcs = {}
    for obj in p.glob("probe.probe.*rcgu.o"):
        for k,(b,r) in extract(obj,"5PairC").items():
            if len(b)==276:
                funcs[k]=b,r
from map_probe_symbols import portable_name
def stable(symbol):
    check(isinstance(symbol, str), "symbol is not text")
    if re.fullmatch(r"anon\.[0-9a-f]{32}\.[0-9]+(?:\.llvm\.[0-9]+)?", symbol):
        return "anon." + symbol.split(".")[2]
    return portable_name(symbol)

funcs = {stable(k): (b, [dict(f, symbol=stable(f["symbol"])) for f in fields])
         for k, (b, fields) in funcs.items()}
name, = funcs
ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
loc = sec[".data.rel.ro"]["offset"] - sec[".data.rel.ro"]["address"]
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
free, panic = 0x64df4a0, 0x64df4c0
check(relative[free] == 0x635de30 and relative[panic] == 0x1680cab, "slots")
rows = [
    (0x24ae690,0x244be40,0x24726c0,0x24aa710,[
        (0x24b34a0,29),(0x24b34a0,76),(0x24f9fc0,109),(0x24f9fc0,141),
        (0x24f9fc0,188),(0x24f9fc0,221),
    ]),
    (0x277b250,0x244be40,0x24726c0,0x2775780,[
        (0x2791dd0,977),(0x27c23f0,582),(0x27e7700,894),(0x27f71e0,863),
        (0x28062e0,650),(0x2826e60,61),(0x2826e60,140),
    ]),
    (0x57dbb30,0x51e48d0,0x5247710,0x57d70d0,[
        (0x57e12a0,29),(0x57e12a0,76),(0x585b2c0,109),(0x585b2c0,141),
        (0x585b2c0,188),(0x585b2c0,221),
    ]),
    (0x5b165d0,0x51e48d0,0x5247710,0x5b0ad00,[
        (0x4df1150,45),(0x4df1150,141),(0x51bb6b0,45),(0x51bb6b0,141),
        (0x594f2d0,45),(0x594f2d0,141),(0x5981470,861),(0x5981470,1020),
        (0x5999260,765),(0x5999260,908),(0x59cc820,765),(0x59cc820,892),
        (0x5b177a0,45),(0x5b177a0,141),(0x5b4b450,45),(0x5b4b450,92),
    ]),
]
body,fields=funcs[name]
for s,step,tail,item,callers in rows:
    for parent,offset in callers:
        ops = {i.address-parent:i for i in decoder.disasm(data(parent),parent)}
        check(ops[offset].mnemonic=="call" and ops[offset].op_str==hex(s),"caller")
    dec = {i.address-s:i for i in decoder.disasm(data(s),s)}
    check(dec[12].disp==32 and dec[173].disp==64,"field offsets")
    check(dec[92].op_str=="rsi, 5" and dec[212].op_str=="rax, 2"
          and dec[216].op_str=="rsi, [rax + rax*4]","strides")
    nested = {i.address-item:i for i in decoder.disasm(data(item),item)}
    check(nested[26].op_str=="rax, 2" and nested[30].op_str=="rsi, [rax + rax*4]"
          and nested[15].op_str==hex(tail),"unwind stride and step")
    expected = [free,step,tail,free,item,0x63f0a50,panic]
    wrong = bytearray(body)
    wrong[215] = 3
    diff = compare(wrong,data(s),fields)["non_relocation_difference_offsets"]
    check(diff==[215],diff)
    print(hex(s),hex(step),hex(item),len(callers))
    register(s,name,f"32/20-byte rings via {step:#x}",expected,dict(callers=callers,control=diff))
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
