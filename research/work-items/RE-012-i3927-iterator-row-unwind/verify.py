"""Check both iterator exits and the cross-function conditional branch."""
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
shard = Path("research/byte-windows/node-runtime-iterator-row-unwind.json")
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
    ident = f"node115-iterator-row-unwind-{s:x}"
    check(not any(w["start"] < ends[s] and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    check(all(r["width"] == 4 and r["addend"] == -4 and body[r["offset"]:r["offset"]+4] == bytes(4)
              for r in rel), rel)
    check(slots(dst, s, rel) == expected, key)
    result = compare(body, dst, rel)
    check(result["relocation_qualified"] and (s == row or branches(body) == branches(dst)), key)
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
    selected.append(dict(id=ident, target="node115", component="node-runtime", dependency="rust-core",
                         label=f"Iterator row cleanup model, original type unknown ({name})",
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
    funcs = extract(obj, "release|prefix|Row")

iterator, row, child = 0x59d39b0, 0x59538b0, 0x5953470
resume, panic, element = 0x63f0a50, 0x64df4c0, 0x5b1e430
outer, fields = funcs["release"]
name = fields[3]["symbol"].removeprefix(".text.")
prefix = fields[1]["symbol"].removeprefix(".text.")
body, jumps = funcs[name]
inner, rel = funcs[prefix]
check("Row" in name and "prefix" in prefix, name)
check(len(outer) == 242 and len(body) == 51 and len(inner) == 297, "lengths")
check([(r["offset"], r["kind"]) for r in jumps] == [(12, 4), (38, 9), (47, 4)], jumps)
check(jumps[0]["symbol"] == jumps[2]["symbol"] == fields[1]["symbol"], prefix)
check(branches(body) == [(10, "jle", 16)] and branches(data(row)) == [(10, "jle", child-row)], "JLE")
check(data(row)[46] == 0xe9, "tail jump")
prior, = [w for w in windows if w["start"] == child and w["end"] == ends[child]]
check(compare(inner, data(child), rel)["relocation_qualified"], child)
targets = [slot, slot, element, slot, slot, element, resume, slot, slot, resume, panic]
check(slots(data(child), child, rel) == targets, targets)
for group, refs in [(fields, [slot, child, slot, row, slot, resume, panic]),
                    (jumps, [child, slot, child]), (rel, targets)]:
    check(len(group) == len(refs), refs)
    for r, ref in zip(group, refs):
        if ref == slot:
            check(r["symbol"] == "_rjem_sdallocx", r)
        if ref == resume:
            check(r["symbol"] == "_Unwind_Resume", r)
        if ref == panic:
            check("panic_in_cleanup" in r["symbol"], r)
lsda = {int(r["start_va"], 16): int(r["lsda_va"], 16)
        for r in csv.DictReader(fde.decode().splitlines(), delimiter="\t")
        if int(r["start_va"], 16) in (iterator, child)}
for start, header in [(iterator, "ff9b1901144a08a70100"), (child, "ff9b1501106005b70100")]:
    expected = bytes.fromhex(header)
    check(elf[lsda[start]:lsda[start]+len(expected)] == expected, start)
    print(hex(start), hex(lsda[start]), header)
ops = {i.address: i for i in decoder.disasm(data(iterator), 0)}
check(ops[77].mnemonic == ops[191].mnemonic == "call" and ops[167].op_str == "r14, rax", "pad")
check(sum(i.mnemonic == "imul" and i.op_str.endswith(", 0x128") for i in ops.values()) == 2, "stride")
register(iterator, "release", "remaining rows", [slot, child, slot, row, slot, resume, panic],
         dict(lsda=lsda[iterator], row=row, stride=296))
register(row, name, "row cleanup", [child, slot, child],
         dict(prior_window=prior["id"], prefix_sha256=sha(inner), prefix_fields=rel, prefix_targets=targets))
print(prior["id"], hex(row), hex(child), hex(element))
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
