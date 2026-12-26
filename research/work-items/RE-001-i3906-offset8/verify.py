"""Check 56-byte outer rows and 32-byte inner elements across cleanup paths."""
import csv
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

EXPECTED_OFFLINE_LOG_EXACT = ['offset 8 vs 24 [96, 108, 117, 121, 181] [3, 22, 31, 35, 86]', 'outer row 56 inner 32 control 16 differences 185 and 90', 'row 0x5b09d90 tree 0x51df460', 'registered 1 308 291 288']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-offset8.json")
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
    ident = f"node115-offset8-{s:x}"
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
                         label=f"Vec drop with 56-byte rows and map at offset eight, original type unknown",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked callee and destinations",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


slot = 0x64df4a0
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
check(relative[slot] == 0x635de30, "allocator")
def build(source):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "probe.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--crate-type", "bin", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=16", "-Csymbol-mangling-version=v0",
                        "-Cllvm-args=-inline-instr-cost=7", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        funcs = {}

        for obj in path.glob("probe.probe.*.rcgu.o"):
            funcs.update(extract(obj,"Vec|drop_in_place"))
        return funcs


source = (here / "probe.rs").read_text()


funcs = build(source)
s = 0x5b502e0
row = 0x5b09d90
step = 0x51df460
for parent, pc in [(0x4f2dbb0, 0x4f2dbb7), (0x4f3e280, 0x4f3e345)]:
    ops = {i.address: i for i in decoder.disasm(data(parent), parent)}
    check(ops[pc].mnemonic == "call" and ops[pc].op_str == hex(s), hex(pc))
    if parent == 0x4f2dbb0:
        for pos in (24, 66):
            check(ops[parent+pos].mnemonic == "imul" and ops[parent+pos].op_str == "rsi, rax, 0x38", pos)
check(any(w["start"] == step and w["end"] == ends[step] for w in windows), "tree record")
check(relative[0x64df4c0] == 0x1680cab, "panic")


def extract_pair(objects):
    key, = [k for k, (b, _) in objects.items() if "3VecT" in k and "4Drop4drop" in k and len(b) == 308]
    body, rel = objects[key]
    check([(r["offset"], r["kind"]) for r in rel] == [(190, 9), (231, 4), (285, 4), (298, 4), (304, 9)], rel)
    check(rel[0]["symbol"] == "_rjem_sdallocx" and "dying_next" in rel[1]["symbol"]
          and rel[3]["symbol"] == "_Unwind_Resume" and "panic_in_cleanup" in rel[4]["symbol"], rel)
    inner, refs = objects[rel[2]["symbol"].removeprefix(".text.")]
    check(slots(data(row), row, refs) == [slot, step], "row destinations")
    return key, compare(body, data(s), rel), compare(inner, data(row), refs)


name, main, cleanup = extract_pair(funcs)
check(main["relocation_qualified"] and cleanup["relocation_qualified"], "32-byte model")
_, short, short_cleanup = extract_pair(build(source.replace("[u64; 3]", "[u64; 1]")))
check(short["non_relocation_difference_offsets"] == [185]
      and short_cleanup["non_relocation_difference_offsets"] == [90], "16-byte control")
late = source.replace("u8; 8", "u8; 20").replace("Data<u64, [u64; 3], 2>", "Map<u64, [u64; 3]>")
_, moved, moved_row = extract_pair(build(late))
check(moved["non_relocation_difference_offsets"] == [96, 108, 117, 121, 181], "later map")
check(moved_row["non_relocation_difference_offsets"] == [3, 22, 31, 35, 86], "later row")
print("offset 8 vs 24", moved["non_relocation_difference_offsets"], moved_row["non_relocation_difference_offsets"])
print("outer row 56 inner 32 control 16 differences 185 and 90")
print("row", hex(row), "tree", hex(step))
register(s, name, "nested map row cleanup", [slot, step, row, 0x63f0a50, 0x64df4c0],
         dict(calls=[0x4f2dbb7, 0x4f3e345], row_edges=[slot, step]))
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
