"""Compare three map strides in 56-byte rows on normal and unwind paths."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x2325cc0 0x2445350 0x2304540 32 3', '0x23261c0 0x244ea80 0x23060e0 112 12', '0x23280f0 0x24465c0 0x22fdd80 16 11', '0x2329540 0x244ea80 0x2305590 112 12', 'registered 4 1232 1156 1152']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-vector56-strides.json")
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
    ident = f"node115-vector56-strides-{s:x}"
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
                         label=f"Vector of 56-byte rows: {key}",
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
        for k,(b,r) in extract(obj,"3Row").items():
            if len(b)==308 and "3Vec" in k and "4Drop4drop" in k:
                funcs[k]=b,r
from map_probe_symbols import portable_name
def stable(symbol):
    if re.fullmatch(r"anon\.[0-9a-f]{32}\.[0-9]+(?:\.llvm\.[0-9]+)?", symbol):
        return "anon." + symbol.split(".")[2]
    return portable_name(symbol)

funcs = {stable(k): (b, [dict(f, symbol=stable(f["symbol"])) for f in fields])
         for k, (b, fields) in funcs.items()}
check(len(funcs)==3,list(funcs))
ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
loc = sec[".data.rel.ro"]["offset"] - sec[".data.rel.ro"]["address"]
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
free, panic = 0x64df4a0, 0x64df4c0
check(relative[free] == 0x635de30 and relative[panic] == 0x1680cab, "slots")
rows = [
    (0x2325cc0,0x2445350,0x2304540,32,[
        (0x2305050,7),(0x23b1fc0,276),(0x2431900,7),
    ]),
    (0x23261c0,0x244ea80,0x23060e0,112,[
        (0x2307350,7),(0x23ae650,254),(0x23b94e0,276),(0x2433900,7),
        (0x277db00,7),(0x2794480,800),(0x27a9270,573),(0x27f1b00,631),
        (0x280a4e0,316),(0x281ece0,600),(0x2d9b100,139),(0x2defad0,7),
    ]),
    (0x23280f0,0x24465c0,0x22fdd80,16,[
        (0x2301970,7),(0x23b8b30,254),(0x242df60,7),(0x2779230,7),
        (0x278fb60,573),(0x27b1d10,800),(0x27f7df0,631),(0x27fef40,316),
        (0x2820dc0,600),(0x2da5ae0,139),(0x2de0b40,7),
    ]),
    (0x2329540,0x244ea80,0x2305590,112,[
        (0x2306880,7),(0x239ffc0,254),(0x23a9310,276),(0x2432e90,7),
        (0x277cfd0,7),(0x279fc20,800),(0x27a4270,573),(0x27e0d80,600),
        (0x27e1340,631),(0x28016b0,316),(0x2daaa60,139),(0x2dee8d0,7),
    ]),
]
for s,step,item,width,callers in rows:
    name, = [k for k in funcs if f"3RowKj{width//8:x}_" in k]
    body,fields = funcs[name]
    for parent,offset in callers:
        ops = {i.address-parent:i for i in decoder.disasm(data(parent),parent)}
        check(ops[offset].mnemonic=="call" and ops[offset].op_str==hex(s),"caller")
    dec = {i.address-s:i for i in decoder.disasm(data(s),s)}
    check(dec[84].op_str=="rcx, r13, 0x38" and dec[92].disp==24,"layout")
    nested = {i.address-item:i for i in decoder.disasm(data(item),item)}
    for op in (nested[22],dec[111]):
        check((op.mnemonic=="shl" and 1<<op.operands[1].imm==width) or
              (op.mnemonic=="imul" and op.operands[2].imm==width),"stride")
    check(nested[150].op_str==dec[230].op_str==hex(step) and dec[284].op_str==hex(item),"exits")
    expected = [free,step,item,0x63f0a50,panic]
    for other,(alt,rel) in funcs.items():
        if other!=name:
            check(not compare(alt,data(s),rel)["relocation_qualified"],"wrong width")
    print(hex(s),hex(step),hex(item),width,len(callers))
    register(s,name,f"ring stride {width} via {step:#x}",expected,dict(callers=callers,width=width))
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
