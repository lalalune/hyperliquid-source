"""Compare paired map release and second-field cleanup on normal and unwind paths."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x2301c00 0x244be40 0x2447f90 0x22f98a0 PairA 21', '0x594bc90 0x51e48d0 0x51dc470 0x59453e0 PairA 3', '0x23119a0 0x2450bb0 0x244c5a0 0x22fcd10 PairB 20', '0x5957790 0x51e0e30 0x51e3a10 0x5947420 PairB 5', '0x2306190 0x2448aa0 0x2448aa0 0x22fdc10 PairC 4', 'registered 5 1810 1684 1670']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-adjacent-map-unwind.json")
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
    ident = f"node115-adjacent-map-unwind-{s:x}"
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
                         label=f"Adjacent maps: {key}",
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
                    "-Cllvm-args=-rotation-max-header-size=2","-Cllvm-args=-likely-branch-weight=2", "-Cllvm-args=-disable-constant-hoisting","-Csave-temps", "-Clinker=true",
                    "--out-dir", str(p), str(p / "probe.rs")], check=True)
    funcs = {}
    for obj in p.glob("probe.probe.*rcgu.o"):
        for k,(b,r) in extract(obj,"5Pair").items():
            if len(b)==362 and "drop_in_place" in k:
                funcs[k]=b,r
from map_probe_symbols import portable_name
def stable(symbol):
    if re.fullmatch(r"anon\.[0-9a-f]{32}\.[0-9]+(?:\.llvm\.[0-9]+)?", symbol):
        return "anon." + symbol.split(".")[2]
    return portable_name(symbol)

funcs = {stable(k): (b, [dict(f, symbol=stable(f["symbol"])) for f in fields])
         for k, (b, fields) in funcs.items()}
check(len(funcs)==3,list(funcs))
free,panic = 0x64df4a0,0x64df4c0
rows = [
    (0x2301c00,0x244be40,0x2447f90,0x22f98a0,"PairA",0,20,[
        (0x2305270,47),(0x2306530,66),(0x2306530,138),(0x23283a0,50),
        (0x23283a0,79),(0x2432c70,66),(0x2432c70,138),(0x277cc80,66),
        (0x277cc80,138),(0x27a9840,930),(0x27a9840,1107),(0x27cc670,690),
        (0x27cc670,860),(0x27e00d0,658),(0x27e00d0,791),(0x28065e0,322),
        (0x28065e0,523),(0x2820440,674),(0x2820440,796),(0x2dee310,66),
        (0x2dee310,138),
    ]),
    (0x594bc90,0x51e48d0,0x51dc470,0x59453e0,"PairA",0,20,[
        (0x594e900,47),(0x59d1e30,82),(0x59d1e30,145),
    ]),
    (0x23119a0,0x2450bb0,0x244c5a0,0x22fcd10,"PairB",8,40,[
        (0x22f9590,48),(0x22f9590,144),(0x2428080,48),(0x2428080,144),
        (0x27749b0,48),(0x27749b0,144),(0x2788880,1024),(0x2788880,1183),
        (0x27894f0,336),(0x27894f0,559),(0x27e9d10,896),(0x27e9d10,1039),
        (0x28074a0,928),(0x28074a0,1071),(0x2815f90,320),(0x2815f90,543),
        (0x2da3680,144),(0x2da3680,479),(0x2dd6d10,48),(0x2dd6d10,144),
    ]),
    (0x5957790,0x51e0e30,0x51e3a10,0x5947420,"PairB",8,40,[
        (0x597b7d0,1137),(0x59c39e0,1008),(0x59c9420,1025),(0x59d4140,64),
        (0x59d4140,143),
    ]),
    (0x2306190,0x2448aa0,0x2448aa0,0x22fdc10,"PairC",48,96,[
        (0x23073b0,45),(0x23073b0,125),(0x2433960,45),(0x2433960,125),
    ]),
]
for s,first,step,item,marker,field,width,callers in rows:
    name, = [k for k in funcs if marker in k]
    for parent,offset in callers:
        ops = {i.address-parent:i for i in decoder.disasm(data(parent),parent)}
        check(ops[offset].mnemonic=="call" and ops[offset].op_str==hex(s),"caller")
    dec = {i.address-s:i for i in decoder.disasm(data(s),s)}
    nested = {i.address-item:i for i in decoder.disasm(data(item),item)}
    check(dec[12].disp==field and dec[163].disp==field+32,"fields")
    check(dec[150].op_str==hex(first) and dec[310].op_str==nested[150].op_str==hex(step),"steps")
    check(dec[343].op_str==hex(item),"landing")
    scale = 1<<nested[21].operands[1].imm
    check(scale*(1+nested[25].operands[1].mem.scale)==width,"stride")
    for k,(b,r) in funcs.items():
        if k!=name and len(b)==len(data(s)):
            check(not compare(b,data(s),r)["relocation_qualified"],"other layout")
    print(hex(s),hex(first),hex(step),hex(item),marker,len(callers))
    register(s,name,f"{marker} at {field} and {field+32}",[free,first,free,step,item,0x63f0a50,panic],
             dict(callers=callers,first_offset=field,second_stride=width))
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
