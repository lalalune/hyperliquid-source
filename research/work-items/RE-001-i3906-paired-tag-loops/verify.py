"""Compare a vector release model and check both nested destructors."""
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
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-paired-tag-loops.json")
index = Path("research/byte-windows.json")
evidence = here / "records.json"
archive = here / "bodies.bin"
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True


EXPECTED_OFFLINE_EXACT = ['0x3d86bd0 0x3da5ac0 648 296 361 [-432, -144] [-296, -392, -8, -104]', '0x3d890c0 0x3da6cd0 632 309 358 [-432, -144] [-296, -392, -8, -104]', 'registered 2 76 62 60']

def offline_exact_mismatch(value):
    return None if list(value) == EXPECTED_OFFLINE_EXACT else 'offline.log'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if offline_exact_mismatch((_packet / 'offline.log').read_text().splitlines()):
        raise SystemExit('offline.log exact mismatch')

_exact_packet_check()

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
            if i.mnemonic.startswith("j")]


windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected = [], []
archive_data = bytearray()


def register(s, name, key, expected, context):
    body, rel = funcs[name]
    dst = data(s)
    ident = f"node115-paired-tag-loops-{s:x}"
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
                         label=f"Paired tag outer release, original type unknown ({name})",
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
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    (path / "probe.rs").write_bytes((here / "probe.rs").read_bytes())
    subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                    "--crate-type", "staticlib", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                    "-Clto=thin", "-Ccodegen-units=1", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
    obj, = path.glob("probe.probe.*.rcgu.o")
    funcs = extract(obj, "first|second|elements")

for name, s, child, stride, size, src_len, dst_len in [
    ("first", 0x3d86bd0, 0x3da5ac0, 648, 40, 296, 361),
    ("second", 0x3d890c0, 0x3da6cd0, 632, 36, 309, 358),
]:
    body, fields = funcs[name]
    check(len(body) == size and [(r["offset"], r["kind"]) for r in fields] == [(5, 4), (size-6, 9)]
          and fields[1]["symbol"] == "_rjem_sdallocx", fields)
    nested = fields[0]["symbol"].removeprefix(".text.")
    loop, rel = funcs[nested]
    target = data(child)
    check((len(loop), len(target)) == (src_len, dst_len), nested)
    check(len(rel) == 1 and rel[0]["symbol"] == "_rjem_sdallocx", rel)
    for code, base in [(target, child), (loop, 0)]:
        ops = list(decoder.disasm(code, base))
        loads = [i for i in ops if i.mnemonic == "mov" and i.op_str.startswith("r13, qword ptr [rip")]
        load, = loads
        if base:
            check(load.address+load.size+load.disp == slot, child)
            check(sum(i.op_str == "rsi, r15" and i.mnemonic == "cmp" for i in ops) == 4, child)
            check(any(i.op_str == "r15, 0x8000000000000000" for i in ops), child)
        else:
            check(load.address + load.disp_offset == rel[0]["offset"], nested)
            check(sum(i.mnemonic == "jle" for i in ops) == 4, nested)
        check(sum(i.mnemonic == "call" and i.op_str == "r13" for i in ops) == 5, name)
        check(sum(i.mnemonic == "shl" and i.op_str == "rsi, 5" for i in ops) == 4, name)
        check(any(i.mnemonic == "imul" and i.operands[-1].imm == stride for i in ops), name)
        tags = [i.operands[0].mem.disp for i in ops if i.mnemonic == "cmp" and i.op_str.endswith(", 2")]
        check(tags == [-432, -144], tags)
        caps = [i.operands[1].mem.disp for i in ops if i.mnemonic == "mov"
                and i.op_str.startswith("rsi, qword ptr [") and i.operands[1].mem.disp < 0]
        check(caps == [-296, -392, -8, -104], caps)
    register(s, name, str(stride), [child, slot], dict(child=child, stride=stride, symbol=nested))
    ident = f"node115-paired-tag-loops-{child:x}"
    check(not any(w["start"] < ends[child] and child < w["end"] and w["id"] != ident for w in windows), child)
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-alloc",
                         label=f"Nested release loop, stride {stride}, differing guards",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=child, end=ends[child], target_body_sha256=sha(target), evidence=str(evidence),
                         comparison_mode="extent-mismatch", boundary_basis="Whole loop symbol and complete FDE",
                         source=dict(path=str(archive), encoding="binary", offset=len(archive_data),
                                     length=len(loop), body_sha256=sha(loop))))
    archive_data.extend(loop)
    records[-1]["context"].update(source_fields=rel, target_slot=slot, tags=tags, capacities=caps,
                                  source_length=len(loop), target_length=len(target))
    print(hex(s), hex(child), stride, len(loop), len(target), tags, caps)
print("registered", len(records), sum(len(data(r["start"])) for r in records),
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
