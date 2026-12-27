"""Compare state zero cleanup and state three flag reset on normal and unwind paths."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x2ca9ec0 0x2cc1120 0x2c845c0 0x2c9d280', '0x5a5a510 0x5a64aa0 0x5a3d030 0x5a50650', '0x5a44a10 0x5a60a50 0x5a41860 0x5a5ae00', 'registered 3 296 240 236']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-state-three-flag.json")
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
    ident = f"node115-state-three-flag-{s:x}"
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
                         label=f"State cleanup: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and nested release",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


funcs = {}
for marker,size,options in [("5Owner",114,[]),("10OtherOwner",68,["-Cllvm-args=-disable-branch-fold"])]:
    with tempfile.TemporaryDirectory(dir="work") as folder:
        p = Path(folder)
        (p / "probe.rs").write_bytes((here / "probe.rs").read_bytes())
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0",
                        "-Clto=thin", "-Ccodegen-units=16", "-Cllvm-args=-inline-threshold=450",
                        "-Cllvm-args=-rotation-max-header-size=2", "-Csave-temps", "-Clinker=true",*options,
                        "--out-dir", str(p), str(p / "probe.rs")], check=True)
        for obj in p.glob("probe.probe.*rcgu.o"):
            for k,(b,r) in extract(obj,marker).items():
                if len(b)==size and "drop_in_place" in k:
                    funcs[k]=b,r
from map_probe_symbols import portable_name
def stable(symbol):
    if re.fullmatch(r"anon\.[0-9a-f]{32}\.[0-9]+(?:\.llvm\.[0-9]+)?", symbol):
        return "anon." + symbol.split(".")[2]
    return portable_name(symbol)

funcs = {stable(k): (b, [dict(f, symbol=stable(f["symbol"])) for f in fields])
         for k, (b, fields) in funcs.items()}
check(len(funcs)==2,list(funcs))
name, = [k for k in funcs if "5Owner" in k]
def code(addr):
    return {i.address-addr:i for i in decoder.disasm(data(addr),addr)}
rows = [
    (0x2ca9ec0,0x2cc1120,27329,18653,0x2c845c0,0x2c9d340,0x2c9d280),
    (0x5a5a510,0x5a64aa0,16862,14705,0x5a3d030,0x5a50710,0x5a50650),
]
for s,parent,off,peer,pending,second,first in rows:
    caller,dec = code(parent),code(s)
    for pos,dest in ((off,s),(peer,pending)):
        check(caller[pos].mnemonic=="call" and caller[pos].op_str==hex(dest),"caller")
    check(dec[7].disp==0x8db and dec[18].op_str=="eax, 3","tag")
    check(dec[23].disp==480 and dec[50].disp==152,"fields")
    for pos in (35,99):
        check(dec[pos].disp==0x8dc and dec[pos].operands[1].imm==0,"reset")
    check(dec[72].op_str==dec[83].op_str==hex(first),"landing")
    print(hex(s),hex(parent),hex(pending),hex(first))
    register(s,name,f"flag after {pending:#x}",[pending,second,first,first,0x64df4c0,0x63f0a50],
             dict(caller=parent,offset=off,pending_call=peer))
name, = [k for k in funcs if "10OtherOwner" in k]
s,parent,pending = 0x5a44a10,0x5a60a50,0x5a41860
caller,dec = code(parent),code(s)
for pos,dest in ((5007,s),(3347,pending),(4927,pending)):
    check(caller[pos].mnemonic=="call" and caller[pos].op_str==hex(dest),"peer")
check(dec[1].disp==0xb82 and dec[12].op_str=="eax, 3","state")
check(dec[20].op_str=="rdi, 0x5a8" and dec[41].op_str=="rdi, 0x30","layout")
for pos in (32,53):
    check(dec[pos].disp==0xb81 and dec[pos].operands[1].imm==0,"reset")
print(hex(s),hex(parent),hex(pending),hex(0x5a5ae00))
register(s,name,"flag before tag",[pending,0x5a5ae00,0x63f0a50],
         dict(caller=parent,offset=5007,pending_calls=[3347,4927],disable_branch_fold=True))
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
