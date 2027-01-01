"""Rebuild the MessagePack tracker field from source and verify complete node115 FDEs."""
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
from build import build
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/dex-registry-tracker-bool-field.json")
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
            if i.mnemonic.startswith("j")]


windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected = [], []
archive_data = bytearray()


def register(s, name, key, expected, context):
    body, rel = funcs[name]
    dst = data(s)
    ident = f"node115-tracker-bool-field-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="dex-registry", dependency="vendored-crates",
                         label=f"Tracker c field, MessagePack boolean ({name})",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and destinations",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


caller = 0x4207ed0
s = 0x4309810
parent = here.parent / "RE-007-node115-dex-registry-rmp-key-tracker"
row, = [r for r in json.loads((parent / "records.json").read_bytes())["records"] if r["start"] == caller]
check(row["target_body_sha256"] == sha(data(caller)) and row["end"] == ends[caller], "caller")
refs = {r["offset"]: r for r in row["operands"]}
literal, target = slots(data(caller), caller, [{"offset": 745}, {"offset": 763}])
check(hex(literal) == refs[745]["target"] and elf[literal:literal+1] == b"c", literal)
check(refs[745]["literal_sha256"] == sha(b"c"), "key")
check(target == s and refs[763]["target"] == hex(s) and refs[763]["bytes"] == len(data(s)), s)
check("SerializeStruct$GT$15serialize_field" in refs[763]["probe_symbol"], "caller relocation")
setup = list(decoder.disasm(data(caller)[742:767], caller+742))
check([i.mnemonic for i in setup] == ["lea", "lea", "mov", "mov", "call"], "setup")
check(setup[0].op_str.startswith("rdx, [rip") and setup[3].op_str == "ecx, 1", "field arguments")
check(setup[-1].operands[0].imm == s, "call")
edges = [0x3d52310] + [0x43bd910]*3
labels = {w["start"]: w["label"] for w in windows}
check("Marker5to_u8" in labels[edges[0]] and "do_reserve_and_handle" in labels[edges[1]], "helpers")
ops = {i.address: i for i in decoder.disasm(data(s), 0)}
for pos, mnemonic, operands in [(14, "cmp", "byte ptr [rsi + 0x1b], 0"), (18, "je", "0x4d"),
                                (40, "mov", "byte ptr [rax + r15], 0xa1"),
                                (61, "movzx", "edx, byte ptr [rdx]"), (86, "or", "cl, 0xc2"),
                                (101, "mov", "byte ptr [rcx + r15], al")]:
    check((ops[pos].mnemonic, ops[pos].op_str) == (mnemonic, operands), pos)
with tempfile.TemporaryDirectory() as tmp:
    funcs = {n: pair for path in build(tmp) for n, pair in extract(path, "serialize_field").items()}
name, = [n for n, (body, _) in funcs.items()
         if "SerializeStruct$GT$15serialize_field" in n and len(body) == len(data(s))]
body, rel = funcs[name]
check([(r["offset"], r["kind"]) for r in rel] == [(93, 4), (159, 4), (199, 4), (245, 4)], rel)
check("Marker5to_u8" in rel[0]["symbol"] and "do_reserve_and_handle" in rel[1]["symbol"], name)
check(len({r["symbol"] for r in rel[1:]}) == 1, "reserve")
for r, dst in zip(rel, edges, strict=True):
    insn = ops[r["offset"]-1]
    check(insn.mnemonic == "call" and insn.operands[0].imm + s == dst, dst)
register(s, name, "c", edges, dict(caller=caller, site=caller+762, literal=literal, parent=row["id"]))
print(hex(caller+762), "c", hex(s), name)
print("targets", [hex(d) for d in edges])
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
