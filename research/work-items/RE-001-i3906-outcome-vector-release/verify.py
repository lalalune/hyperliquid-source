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

EXPECTED_OFFLINE_LOG_EXACT = ['0x18d8166 lea rdi, [rsp + 0x50] -> 0x1893e40', '0x18d8201 lea rdi, [rsp + 0x1d8] -> 0x1893e40', '0x18d8260 lea rdi, [rsp + 0x350] -> 0x1893e40', '160 0x2328950 123 node115-alt-decode13-2328950', '0x188e340 0x2328950 0x64df4a0 [24, 28]', '0x1da35f0 0x2328950 0x64df4a0 [24, 28]', '0x2aa4e40 0x2328950 0x64df4a0 [24, 28]', '0x2c8fba0 0x2328950 0x64df4a0 [24, 28]', '0x2de7170 0x2328950 0x64df4a0 [24, 28]', '192 0x23248a0 163 node115-alt-decode13-23248a0', '0x1893e40 0x23248a0 0x64df4a0 [24, 28]', '0x1da6080 0x23248a0 0x64df4a0 [24, 28]', '0x2aa8b00 0x23248a0 0x64df4a0 [24, 28]', '0x2c91c50 0x23248a0 0x64df4a0 [24, 28]', '0x2debc40 0x23248a0 0x64df4a0 [24, 28]', 'registered 10 400 324 320']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-outcome-vector-release.json")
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
            if i.mnemonic.startswith("j")]


windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected = [], []
archive_data = bytearray()


def register(s, name, key, expected, context):
    body, rel = funcs[name]
    dst = data(s)
    ident = f"node115-outcome-vector-release-{s:x}"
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
                         label=f"Outcome vector release model, original type unknown ({name})",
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
caller = 0x18d5760
ops = list(decoder.disasm(data(caller), caller))
calls = [(ins.address, ops[j-1].mnemonic, ops[j-1].op_str) for j, ins in enumerate(ops)
         if ins.mnemonic == "call" and ins.operands[0].type == capstone.CS_OP_IMM
         and ins.operands[0].imm == 0x1893e40]
check(calls == [(0x18d8166, "lea", "rdi, [rsp + 0x50]"),
                (0x18d8201, "lea", "rdi, [rsp + 0x1d8]"),
                (0x18d8260, "lea", "rdi, [rsp + 0x350]")], calls)
for site, mnemonic, arg in calls:
    print(hex(site), mnemonic, arg, "-> 0x1893e40")

with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    (path / "probe.rs").write_bytes((here / "probe.rs").read_bytes())
    subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                    "--crate-type", "staticlib", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                    "-Clto=thin", "-Ccodegen-units=1", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
    obj, = path.glob("probe.probe.*.rcgu.o")
    funcs = extract(obj, "first|second|elements")

for name, other, stride, child, parents in [
    ("first", "second", 160, 0x2328950, [0x188e340, 0x1da35f0, 0x2aa4e40, 0x2c8fba0, 0x2de7170]),
    ("second", "first", 192, 0x23248a0, [0x1893e40, 0x1da6080, 0x2aa8b00, 0x2c91c50, 0x2debc40]),
]:
    body, fields = funcs[name]
    check(len(body) == 40 and [(r["offset"], r["kind"]) for r in fields] == [(5, 4), (34, 9)]
          and fields[1]["symbol"] == "_rjem_sdallocx", fields)
    nested = fields[0]["symbol"].removeprefix(".text.")
    loop, rel = funcs[nested]
    check("elements" in nested and len(rel) == 1 and rel[0]["symbol"] == "_rjem_sdallocx", nested)
    check(slots(data(child), child, rel) == [slot], child)
    result = compare(loop, data(child), rel)
    check(result["relocation_qualified"], child)
    prior, = [w for w in windows if w["start"] == child and w["end"] == ends[child]]
    print(stride, hex(child), len(loop), prior["id"])
    for s in parents:
        control = compare(funcs[other][0], data(s), funcs[other][1])
        diff = control["non_relocation_difference_offsets"]
        check(diff == [24, 28], s)
        register(s, name, str(stride), [child, slot],
                 dict(stride=stride, control_offsets=diff, nested_symbol=nested, nested_comparison=result,
                      nested_relocations=rel, prior_window=prior["id"]))
        print(hex(s), hex(child), hex(slot), diff)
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
