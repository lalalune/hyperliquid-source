"""Rebuild Rust ICU composition drop glue from source and verify complete node115 FDEs."""
import csv
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone

sys.path.insert(0, "tools")
from byte_progress import compare, load_registry
from elf_index import sections
from packet_files import unchanged

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
extract = runpy.run_path(str(here.parent / 'RE-001-node115-upper-l1map-drop-variants' / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-idna-composition.json")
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
rela = sec[".rela.dyn"]
relative = {slot: add for slot, kind, add in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
got, = [slot for slot, add in relative.items() if add == 0x635de30]
check(got == 0x64df4a0, "allocator slot")
s = 0x2e9eab0
calls = []
for start, base, sites in [(0x2ea1990, 0x58, [0x2ea25d6]), (0x2e9ef80, 0xb8, [0x2ea1960, 0x2ea1982])]:
    ops = list(decoder.disasm(elf[start+shift:ends[start]+shift], start))
    for site in sites:
        k, = [j for j, i in enumerate(ops) if i.address == site]
        check([(i.mnemonic, i.op_str) for i in ops[k-1:k+3]] == [
            ("lea", f"rdi, [rsp + {base:#x}]"), ("call", hex(s)),
            ("mov", "rdi, rbx"), ("call", "0x63f0a50")], site)
        calls.append(dict(caller=start, site=site, base=base))
    if base == 0x58:
        m = {i.address: (i.mnemonic, i.op_str) for i in ops}
        check(m[0x2ea1a20] == ("mov", "rsi, qword ptr [rsp + 0x78]"), start)
        for at in (0x2ea1a28, 0x2ea1a4a):
            check(m[at] == ("cmp", "rsi, 0x12") and m[at+4][0] == "jb", at)

with tempfile.TemporaryDirectory() as tmp:
    subprocess.run(["cargo", "+1.95.0", "rustc", "--locked", "--offline", "--release",
                    "--target", "x86_64-unknown-linux-gnu", "--target-dir", tmp,
                    "--lib", "--", "--emit=obj", "-C", "save-temps"], cwd=here, check=True)
    obj, = Path(tmp).glob("x86_64-unknown-linux-gnu/release/deps/composition_drop-*.composition_drop.*.rcgu.o")
    functions = extract(obj, "drop_in_place")
(name, (body, rel)), = [(n, v) for n, v in functions.items() if "WithWord" in n]
baseline, = [b for n, (b, _) in functions.items() if "icu_normalizer..Composition" in n]
check(len(baseline) == 56 and len(body) == 57, "layout")
check(rel == [dict(offset=o, width=4, kind=9, addend=-4, symbol="_rjem_sdallocx") for o in (26, 51)], rel)
controls = dict(bare=baseline.hex())
windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected = [], []
end = ends[s]
ident = f"node115-idna-composition-{s:x}"
check(not any(w["start"] < end and s < w["end"] and w["id"] != ident for w in windows), hex(s))
dst = elf[s+shift:end+shift]
ins = list(decoder.disasm(dst, s))
check(len(dst) == 57 and ins[-1].address+ins[-1].size == end, s)
branches = [(i.address-s, i.mnemonic, i.operands[0].imm-s) for i in ins if i.mnemonic in ("jb", "je")]
check(branches == [(12, "jb", 30), (37, "je", 55)], s)
edges = [i for i in ins if i.mnemonic in ("call", "jmp")]
check([i.mnemonic for i in edges] == ["call", "jmp"], "allocator transfers")
check([i.address-s+i.disp_offset for i in edges] == [26, 51] and
      all(i.disp_size == 4 and i.operands[0].mem.base == capstone.x86.X86_REG_RIP for i in edges) and slots(dst, s, rel) == [got, got], s)
result = compare(body, dst, rel)
check(result["relocation_qualified"] and calls, s)
for pos in range(len(dst)):
    bad = bytearray(dst)
    bad[pos] ^= 1
    survives = compare(body, bad, rel)["relocation_qualified"]
    check(survives == (26 <= pos < 30 or 51 <= pos < 55) and (not survives or slots(bad, s, rel) != [got, got]), pos)
print(hex(s), len(dst), result["raw_equal_bytes"], 49, hex(got), len(calls))
records.append(dict(start=s, end=end, source_offset=0, symbol=name, calls=calls, relocations=rel,
                    comparison=result, branches=branches, allocator_slot=got,
                    source_body_sha256=sha(body), target_body_sha256=sha(dst)))
selected.append(dict(id=ident, target="node115", component="foundation", dependency="vendored-crates",
                     label=f"ICU composition cleanup at {s:#x} (layout representative)",
                     source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                     start=s, end=end, target_body_sha256=sha(dst), evidence=str(evidence),
                     boundary_basis="Complete FDE, compiler symbol, checked branches, returns and allocator slot",
                     source=dict(path=str(archive), encoding="binary", offset=0,
                                 length=len(body), body_sha256=sha(body)),
                     relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))
files = {archive: body, evidence: encode(dict(target_sha256=sha(elf), controls=controls, records=records)),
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
