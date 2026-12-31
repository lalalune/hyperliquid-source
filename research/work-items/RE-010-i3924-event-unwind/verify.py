"""Compare a tagged cleanup model and check both nested destructors."""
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
shard = Path("research/byte-windows/action-dispatch-event-unwind.json")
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
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n").encode()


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
    ident = f"node115-event-unwind-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="action-dispatch", dependency="rust-core",
                         label=f"Event unwind release model, original type unknown ({name})",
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
    events = (here.parent / "RE-010-node115-vote-event-handlers" / "events.rs").read_bytes()
    check(sha(events) == "8fe6fa135af69db0bea8e4f69434a5fb073b93a7e87e11c277e0d52a5edbf5c9", "events")
    (path / "events.rs").write_bytes(events)
    (path / "probe.rs").write_bytes((here / "probe.rs").read_bytes())
    subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                    "--crate-type", "staticlib", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                    "-Clto=thin", "-Ccodegen-units=1", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
    obj, = path.glob("probe.probe.*.rcgu.o")
    funcs = extract(obj, "release|event")

    raw = obj.read_bytes()

s, child, table = 0x51b6c20, 0x51c1890, 0x91d8dc
body, fields = funcs["release"]
check(len(body) == 48 and [(r["offset"], r["kind"]) for r in fields] == [(31, 9), (44, 4)]
      and fields[0]["symbol"] == "_rjem_sdallocx", fields)
nested = fields[1]["symbol"].removeprefix(".text.")
event, rel = funcs[nested]
check(len(event) == 363 and len(rel) == 9 and rel[0]["symbol"] == ".rodata." + nested, rel)
check(all(r["symbol"] == "_rjem_sdallocx" for r in rel[1:]), rel)
check(slots(data(child), child, rel) == [table]+[slot]*8, child)
check(compare(event, data(child), rel)["relocation_qualified"], child)
prior, = [w for w in windows if w["start"] == child and w["end"] == ends[child]]
section, = [r for r in sections(raw) if r["name"] == ".rela.rodata." + nested]
rows = list(struct.iter_unpack("<QQq", raw[section["offset"]:section["offset"]+section["size"]]))
check([at for at, _, _ in rows] == list(range(0, 96, 4)) and all(info & 0xffffffff == 2 for _, info, _ in rows),
      "table relocations")
cases = [addend-at for at, _, addend in rows]
check(cases == [table+x-child for x in struct.unpack_from("<24i", elf, table)], "cases")
check(set(cases) <= {i.address for i in decoder.disasm(event, 0)}, "case boundaries")

caller = 0x51fb310
lsda, = [int(r["lsda_va"], 16) for r in csv.DictReader(fde.decode().splitlines(), delimiter="\t")
         if int(r["start_va"], 16) == caller]
check(elf[lsda:lsda+21] == bytes.fromhex("ffff0111009901000099010bf50200a401e6010000"), "LSDA")
ops = {i.address: i for i in decoder.disasm(data(caller), caller)}
for pc, dest in [(0x51fb394, child), (0x51fb48d, s), (0x51fb495, 0x63f0a50)]:
    check(ops[pc].mnemonic == "call" and ops[pc].operands[0].imm == dest, pc)
check(ops[0x51fb351].op_str == "r12, [rsp + 0x28]" and ops[0x51fb391].op_str == "rdi, r12", "event")
check(ops[0x51fb372].op_str == "rax, qword ptr [rsp + 0x10]" and
      ops[0x51fb37c].op_str == "rdi, qword ptr [rsp + 0x18]", "vector")
free = ops[0x51fb38b]
check(free.address+free.size+free.disp == slot and ops[0x51fb3ae].mnemonic == "call", "calls")
check(ops[caller+373].op_str == "rbx, rax" and ops[0x51fb488].op_str == "rdi, [rsp + 0x10]", "pad")
print(hex(caller), hex(lsda), hex(caller+373), hex(s), prior["id"], cases)
register(s, "release", "event cleanup", [slot, child],
         dict(caller=caller, lsda=lsda, nested_symbol=nested, prior_window=prior["id"], cases=cases,
              nested_fields=rel, table=table, nested_sha256=sha(event)))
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
