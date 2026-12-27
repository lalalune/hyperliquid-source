"""Compare ring and tree slices on normal and unwind paths."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x24b6520 0x2444fa0 0x24b5f90 44', '0x45363d0 0x39077c0 0x4535e80 44', '0x57e53d0 0x51e06d0 0x57e4e70 35', 'registered 3 924 867 864']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-ring-tree-slices.json")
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
    ident = f"node115-ring-tree-slices-{s:x}"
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
                         label=f"Ring and tree slice cleanup: {key}",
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
                    "-Cllvm-args=-rotation-max-header-size=2", "-Csave-temps", "-Clinker=true",
                    "--out-dir", str(p), str(p / "probe.rs")], check=True)
    funcs = {}
    for obj in p.glob("probe.probe.*rcgu.o"):
        for k,(b,r) in extract(obj,"4Wide").items():
            if len(b)==308 and "drop_in_place" in k:
                funcs[k]=b,r
from map_probe_symbols import portable_name
def stable(symbol):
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
    (0x24b6520,0x2444fa0,0x24b5f90,[
        (0x187a3e0,116),(0x187a3e0,127),(0x187a3e0,193),(0x188ae50,191),(0x188ae50,202),
        (0x188ae50,268),(0x189f080,401),(0x189f080,412),(0x189f080,502),(0x1d93480,116),
        (0x1d93480,127),(0x1d93480,193),(0x1dac6e0,401),(0x1dac6e0,412),(0x1dac6e0,502),
        (0x1f4fd20,6698),(0x1f4fd20,6709),(0x1f4fd20,14009),(0x24faf90,81),(0x24faf90,111),
        (0x2a941f0,116),(0x2a941f0,127),(0x2a941f0,193),(0x2ab1850,401),(0x2ab1850,412),
        (0x2ab1850,502),(0x2c82d40,116),(0x2c82d40,127),(0x2c82d40,193),(0x2c97580,401),
        (0x2c97580,412),(0x2c97580,502),(0x2dd85f0,116),(0x2dd85f0,127),(0x2dd85f0,193),
        (0x2ddc630,88),(0x2ddc630,99),(0x2ddc630,165),(0x2de4000,188),(0x2de4000,199),
        (0x2de4000,275),(0x2df7960,401),(0x2df7960,412),(0x2df7960,502),
    ]),
    (0x45363d0,0x39077c0,0x4535e80,[
        (0x3001c90,116),(0x3001c90,127),(0x3001c90,193),(0x3012700,191),(0x3012700,202),
        (0x3012700,268),(0x3026f50,401),(0x3026f50,412),(0x3026f50,502),(0x36cddd0,116),
        (0x36cddd0,127),(0x36cddd0,193),(0x3cd49f0,508),(0x3cd49f0,519),(0x3cd49f0,905),
        (0x3ceddf0,116),(0x3ceddf0,127),(0x3ceddf0,193),(0x3cf1ea0,88),(0x3cf1ea0,99),
        (0x3cf1ea0,165),(0x3cf82b0,188),(0x3cf82b0,199),(0x3cf82b0,275),(0x3d0a590,401),
        (0x3d0a590,412),(0x3d0a590,502),(0x3d857a0,88),(0x3d857a0,99),(0x3d857a0,165),
        (0x3db5ac0,920),(0x3db5ac0,931),(0x3db5ac0,1036),(0x3f1bd90,116),(0x3f1bd90,127),
        (0x3f1bd90,193),(0x3f39ab0,401),(0x3f39ab0,412),(0x3f39ab0,502),(0x407eed0,6714),
        (0x407eed0,6725),(0x407eed0,14057),(0x458b870,81),(0x458b870,111),
    ]),
    (0x57e53d0,0x51e06d0,0x57e4e70,[
        (0x484f110,116),(0x484f110,127),(0x484f110,193),(0x485f780,191),(0x485f780,202),
        (0x485f780,268),(0x4873230,401),(0x4873230,412),(0x4873230,502),(0x4de7110,116),
        (0x4de7110,127),(0x4de7110,193),(0x4dea7e0,88),(0x4dea7e0,99),(0x4dea7e0,165),
        (0x4df49e0,401),(0x4df49e0,412),(0x4df49e0,502),(0x5621300,116),(0x5621300,127),
        (0x5621300,193),(0x5632700,401),(0x5632700,412),(0x5632700,502),(0x57d8810,88),
        (0x57d8810,99),(0x57d8810,165),(0x585e4b0,81),(0x585e4b0,111),(0x5a3b370,116),
        (0x5a3b370,127),(0x5a3b370,193),(0x5a4bc10,401),(0x5a4bc10,412),(0x5a4bc10,502),
    ]),
]
body,fields=funcs[name]
for s,step,item,callers in rows:
    for parent,offset in callers:
        ops = {i.address-parent:i for i in decoder.disasm(data(parent),parent)}
        check(ops[offset].mnemonic=="call" and ops[offset].op_str==hex(s),"caller")
    dec = {i.address-s:i for i in decoder.disasm(data(s),s)}
    check(dec[67].op_str=="rbx, 0x50" and dec[96].disp==24,"outer stride")
    check(dec[182].op_str=="rcx, 3" and dec[186].op_str=="rsi, [rcx + rcx*4]","ring stride")
    nested = {i.address-item:i for i in decoder.disasm(data(item),item)}
    check(nested[87].op_str=="rax, 3" and nested[91].op_str=="rsi, [rax + rax*4]"
          and nested[150].op_str==hex(step),"unwind stride and step")
    check(dec[230].op_str==hex(step) and dec[284].op_str==hex(item),"two paths")
    expected = [free,step,item,0x63f0a50,panic]
    wrong = bytearray(body)
    wrong[185] = 2
    diff = compare(wrong,data(s),fields)["non_relocation_difference_offsets"]
    check(diff==[185],diff)
    print(hex(s),hex(step),hex(item),len(callers))
    register(s,name,f"80-byte records via {step:#x}",expected,dict(callers=callers,control=diff))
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
