"""Compare the two adjacent lists and their independent empty paths on normal and unwind paths."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x36d99a0 6 0x64df4a0 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50', '0x3d07b50 3 0x64df4a0 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50', '0x3f376f0 3 0x64df4a0 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50', '0x36db760 6 0x64df4a0 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50', '0x3d0c4e0 3 0x64df4a0 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50', '0x3f3bca0 3 0x64df4a0 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50', 'registered 6 2682 2562 2562']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-paired-list-ownership.json")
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
    ident = f"node115-paired-list-ownership-{s:x}"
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
                         label=f"Paired list: {key}",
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
                    "-Cllvm-args=-rotation-max-header-size=2", "-Csave-temps", "-Clinker=true","-Cllvm-args=-inline-cold-callsite-threshold=450","-Cllvm-args=-inlinecold-threshold=450",
                    "--out-dir", str(p), str(p / "probe.rs")], check=True)
    funcs = {}
    for obj in p.glob("probe.probe.*rcgu.o"):
        for k,(b,r) in extract(obj,"5Owner").items():
            if len(b) in (445,449) and "drop_in_place" in k:
                funcs[k]=b,r
from map_probe_symbols import portable_name
def stable(symbol):
    if re.fullmatch(r"anon\.[0-9a-f]{32}\.[0-9]+(?:\.llvm\.[0-9]+)?", symbol):
        return "anon." + symbol.split(".")[2]
    return portable_name(symbol)

funcs = {stable(k): (b, [dict(f, symbol=stable(f["symbol"])) for f in fields])
         for k, (b, fields) in funcs.items()}
check(len(funcs)==2,"two layouts")
def code(addr):
    return {i.address-addr:i for i in decoder.disasm(data(addr),addr)}
rows = [
    (0x36d99a0,[0x64df4a0,0x64df4a0,0x64df4a0,0x64df4a0,0x63f0a50],[
        (0x3716e30,225),(0x3718660,225),(0x3718840,223),(0x371e1c0,223),
        (0x3721ab0,225),(0x37220c0,223),
    ]),
    (0x3d07b50,[0x64df4a0,0x64df4a0,0x64df4a0,0x64df4a0,0x63f0a50],[
        (0x3b8f1a0,481),(0x3b8f3a0,481),(0x3b90930,481),
    ]),
    (0x3f376f0,[0x64df4a0,0x64df4a0,0x64df4a0,0x64df4a0,0x63f0a50],[
        (0x3f11990,461),(0x3f11d40,461),(0x3f141c0,461),
    ]),
    (0x36db760,[0x64df4a0,0x64df4a0,0x64df4a0,0x64df4a0,0x63f0a50],[
        (0x3717710,211),(0x3719720,195),(0x371b6e0,171),(0x371f560,210),
        (0x371f720,193),(0x3722860,175),
    ]),
    (0x3d0c4e0,[0x64df4a0,0x64df4a0,0x64df4a0,0x64df4a0,0x63f0a50],[
        (0x3b8d880,437),(0x3b8e430,462),(0x3b8ea20,499),
    ]),
    (0x3f3bca0,[0x64df4a0,0x64df4a0,0x64df4a0,0x64df4a0,0x63f0a50],[
        (0x3f12660,401),(0x3f12810,467),(0x3f13500,442),
    ]),
]
for s,expected,callers in rows:
    for parent,off in callers:
        call = code(parent)[off]
        check(call.mnemonic=="call" and call.op_str==hex(s),"caller")
    dec = code(s)
    width=2064 if s in (0x36d99a0,0x3d07b50,0x3f376f0) else 22
    name,=[k for k in funcs if f"5OwnerKj0_Kj{width:x}_" in k]
    second=166 if width==2064 else 170
    check(dec[33].disp==8 and dec[second].disp==32,"independent heads")
    check(dec[40].op_str==hex(s+second),"empty first")
    for d,base,head in ((0,8,92),(144,32,240)):
        check(dec[64+d].op_str=="esi, 0x28","node release")
        check(dec[head].disp==base,"head update")
        check(dec[128+d].disp==base+8 and dec[136+d].disp==base+16,"tail and count")
        if width==22:
            check(dec[152+d].op_str=="rcx, [rax + rax*4]" and dec[156+d].op_str=="rsi, [rax + rcx*4]" and dec[160+d].op_str=="rsi, rax","22")
        else:
            check(dec[152+d].mnemonic=="imul" and dec[152+d].operands[-1].imm==2064,"2064")
    print(hex(s),len(callers),*[hex(t) for t in expected])
    register(s,name,f"entry {s:#x}",expected,dict(callers=callers))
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
