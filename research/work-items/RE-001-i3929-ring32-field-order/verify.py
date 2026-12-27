"""Compare ring cleanup before and after a 32-byte field on normal and unwind paths."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x2301750 0x244be40 0x24752b0 36', '0x594b380 0x51e48d0 0x524d700 8', '0x2315db0 0x244be40 0x0 1', 'registered 3 713 660 653']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-ring32-field-order.json")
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
    ident = f"node115-ring32-field-order-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-core",
                         label=f"Ring stride 32: {key}",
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
                    "-Cllvm-args=-rotation-max-header-size=2","-Cllvm-args=-likely-branch-weight=2", "-Csave-temps", "-Clinker=true",
                    "--out-dir", str(p), str(p / "probe.rs")], check=True)
    funcs = {}
    for obj in p.glob("probe.probe.*rcgu.o"):
        for k,(b,r) in extract(obj,"5Pair").items():
            if len(b) in (255,203):
                funcs[k]=b,r
from map_probe_symbols import portable_name
def stable(symbol):
    if re.fullmatch(r"anon\.[0-9a-f]{32}\.[0-9]+(?:\.llvm\.[0-9]+)?", symbol):
        return "anon." + symbol.split(".")[2]
    return portable_name(symbol)

funcs = {stable(k): (b, [dict(f, symbol=stable(f["symbol"])) for f in fields])
         for k, (b, fields) in funcs.items()}
check(len(funcs)==2,list(funcs))
ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
loc = sec[".data.rel.ro"]["offset"] - sec[".data.rel.ro"]["address"]
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
free, panic = 0x64df4a0, 0x64df4c0
check(relative[free] == 0x635de30 and relative[panic] == 0x1680cab, "slots")
rows = [
    (0x2301750,0x244be40,0x24752b0,[
        (0x2305340,45),(0x2305340,141),(0x23291d0,45),(0x23291d0,92),
        (0x2431b10,45),(0x2431b10,141),(0x277b400,45),(0x277b400,125),
        (0x277ba10,45),(0x277ba10,141),(0x278bf50,717),(0x278bf50,860),
        (0x2790840,557),(0x2790840,764),(0x27916e0,1549),(0x27916e0,1692),
        (0x27c9260,333),(0x27c9260,540),(0x27cf840,589),(0x27cf840,732),
        (0x27ef140,781),(0x27ef140,924),(0x27effc0,349),(0x27effc0,556),
        (0x27f6620,461),(0x27f6620,684),(0x27fbbe0,637),(0x27fbbe0,764),
        (0x280a8d0,765),(0x280a8d0,892),(0x2da1590,157),(0x2da1590,492),
        (0x2de8e60,45),(0x2de8e60,125),(0x2deb360,45),(0x2deb360,141),
    ]),
    (0x594b380,0x51e48d0,0x524d700,[
        (0x598a5d0,828),(0x5990d60,1649),(0x5996560,858),(0x599da00,698),
        (0x599f150,731),(0x59c47b0,889),(0x59d4b70,61),(0x59d4b70,140),
    ]),
    (0x2315db0,0x244be40,0x0,[
        (0x230eae0,169),
    ]),
]
for s,step,tail,callers in rows:
    name, = [k for k,(b,_) in funcs.items() if len(b)==ends[s]-s]
    body,fields = funcs[name]
    for parent,offset in callers:
        ops = {i.address-parent:i for i in decoder.disasm(data(parent),parent)}
        check(ops[offset].mnemonic=="call" and ops[offset].op_str==hex(s),"caller")
    dec = {i.address-s:i for i in decoder.disasm(data(s),s)}
    if tail:
        check(dec[45].op_str=="rsi, 5" and dec[166].op_str==hex(step),"inner stride")
        check(dec[179].disp==32 and dec[223].disp==32,"same tag")
        check(dec[203].mnemonic=="jmp" and dec[236].mnemonic=="call" and
              dec[203].op_str==dec[236].op_str==hex(tail),"two exits")
        expected = [free,step,tail,tail,0x63f0a50,panic]
        pos = 48
    else:
        check(dec[22].op_str==dec[56].op_str=="rsi, 5" and dec[34].disp==32,"two rings")
        expected = [free,free,step]
        pos = 59
    wrong = bytearray(body)
    wrong[pos]=4
    diff = compare(wrong,data(s),fields)["non_relocation_difference_offsets"]
    check(diff==[pos],diff)
    print(hex(s),hex(step),hex(tail),len(callers))
    register(s,name,f"map at +{0 if tail else 32}",expected,dict(callers=callers,control=diff))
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
