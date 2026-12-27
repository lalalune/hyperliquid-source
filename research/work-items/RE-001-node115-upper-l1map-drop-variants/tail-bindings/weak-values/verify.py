"""Rebuild Rust drop glue from source and verify complete node115 FDEs."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['start bytes raw non_field slot direct_calls', '0x15bc370 31 27 27 0x64df4a0 5', '0x16b7ad0 31 27 27 0x64df4a0 5', '0x2aa8830 31 27 27 0x64df4a0 7']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
extract = runpy.run_path(str(here.parents[1] / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-weak-values.json")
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


def compile_drops():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu",
                        "--edition=2021", "--crate-type", "staticlib", "--emit=obj",
                        "-C", "opt-level=3", "-C", "overflow-checks=true", "-C", "lto=thin",
                        "-C", "codegen-units=1", "-C", "save-temps", "--out-dir", tmp,
                        str(here / "probe.rs")], check=True)
        obj, = Path(tmp).glob("probe.probe.*.rcgu.o")
        return extract(obj, "drop_in_place|^(release|smaller|larger)$")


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
targets = [int(line, 16) for line in (here / "starts.txt").read_text().splitlines()]
check(len(targets) == 3 and sorted(set(targets)) == targets, "cohort")
refs = {s: [] for s in targets}
# Prefilter direct calls, then decode from the enclosing FDE start.
for start, end in sorted(ends.items()):
    buf = elf[start+shift:end+shift]
    j = buf.find(b"\xe8")
    while 0 <= j <= len(buf)-5:
        site = start+j
        dest = site+5+struct.unpack_from("<i", buf, j+1)[0]
        if dest in refs:
            prev = None
            for ins in decoder.disasm(buf, start):
                if ins.address >= site:
                    if ins.address == site and ins.mnemonic == "call" and ins.size == 5:
                        check(prev and prev.mnemonic == "mov" and prev.op_str.startswith("rdi, "), site)
                        refs[dest].append(dict(caller=start, site=site, argument=prev.op_str[5:]))
                    break
                prev = ins
        j = buf.find(b"\xe8", j+1)

objects = compile_drops()
body, rel = objects.pop("release")
check(len(body) == 31 and rel == [dict(kind=9, addend=-4, width=4, offset=26,
                                      symbol="_rjem_sdallocx")], "release")
ins = list(decoder.disasm(body, 0))
check([i.mnemonic for i in ins] == ["lea", "cmp", "ja", "lock dec", "jne", "mov", "xor", "jmp", "ret"],
      "release path")
check(ins[2].operands[0].imm == ins[4].operands[0].imm == ins[-1].address == 30, "returns")
check(ins[3].op_str == "qword ptr [rdi + 8]" and ins[5].operands[1].imm == 216, "layout")
jump = ins[-2]
check(jump.operands[0].mem.base == capstone.x86.X86_REG_RIP and jump.disp == 0
      and jump.disp_size == 4 and jump.address+jump.disp_offset == 26, "slot field")
controls = {}
for name, (alt, fields) in sorted(objects.items()):
    if name in ("smaller", "larger"):
        size = 208 if name == "smaller" else 224
        check(fields == rel and alt == body[:18]+struct.pack("<I", size)+body[22:], name)
    else:
        check("drop_in_place" in name and alt.startswith(bytes.fromhex("488b3f"))
              and len(alt) == (34 if "Option" in name else 30), name)
    controls[name] = dict(code=alt.hex(), relocations=fields)
check(len(controls) == 4 and {"smaller", "larger"} <= controls.keys(), "controls")
windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected = [], []
print("start bytes raw non_field slot direct_calls")
for s in targets:
    end = ends[s]
    ident = f"node115-weak-value-{s:x}"
    check(not any(w["start"] < end and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    dst = elf[s+shift:end+shift]
    check(len(dst) == len(body) and compare(body, dst, rel)["relocation_qualified"], hex(s))
    for alt, fields in objects.values():
        check(len(alt) != len(dst) or not compare(alt, dst, fields)["relocation_qualified"], "control")
    args = sorted(x["argument"] for x in refs[s])
    expected = [f"qword ptr [rbx + {k:#x}]" for k in (40, 48, 48, 96, 96)]
    if s == 0x2aa8830:
        expected += ["r15", "rbx"]
    check(args == expected, args)
    check(slots(dst, s, rel) == [got], hex(s))
    for pos in [0, 9, 16, 18]:
        bad = bytearray(dst)
        bad[pos] ^= 1
        check(not compare(body, bad, rel)["relocation_qualified"], "branch or opcode control")
    field = rel[0]["offset"]
    bad = bytearray(dst)
    bad[field] ^= 1
    check(compare(body, bad, rel)["relocation_qualified"] and slots(bad, s, rel) != [got], "slot control")
    result = compare(body, dst, rel)
    print(hex(s), len(body), result["raw_equal_bytes"], len(body)-4, hex(got), len(args))
    records.append(dict(start=s, end=end, symbol="release", source_offset=0, calls=refs[s],
                        relocations=rel, comparison=result, allocator_slot=got,
                        source_body_sha256=sha(body), target_body_sha256=sha(dst)))
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-alloc",
                         label=f"Rust optional weak value drop at {s:#x} (layout representative)",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=end, target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE, compiler symbol, checked return branches and allocator slot",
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
        check(file.read_bytes() == data, file)
