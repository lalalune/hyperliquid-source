"""Compare a tagged cleanup model and check the unwind guards."""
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
shard = Path("research/byte-windows/transport-writer-iterator-cleanup.json")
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
    ident = f"node115-writer-iterator-cleanup-{s:x}"
    check(not any(w["start"] < ends[s] and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    check(all(r["width"] == 4 and r["addend"] == -4 and body[r["offset"]:r["offset"]+4] == bytes(4)
              for r in rel), rel)
    check(slots(dst, s, rel) == expected, key)
    result = compare(body, dst, rel)
    diff = [6, 17] if s == 0x4c2b990 else []
    check(result["non_relocation_difference_offsets"] == diff, key)
    check(result["relocation_qualified"] == (not diff), key)
    check([(a, t) for a, _, t in branches(body)] == [(a, t) for a, _, t in branches(dst)], key)
    for pos in range(len(dst)):
        bad = bytearray(dst)
        bad[pos] ^= 1
        masked = any(r["offset"] <= pos < r["offset"]+4 for r in rel)
        mutated = compare(body, bad, rel)
        check(mutated["relocation_qualified"] == (masked and not diff), pos)
        if pos not in diff and not masked:
            check(pos in mutated["non_relocation_difference_offsets"], pos)
        check(not masked or slots(bad, s, rel) != expected, pos)
    offset = len(archive_data)
    archive_data.extend(body)
    records.append(dict(start=s, end=ends[s], source_offset=offset, symbol=name, relocations=rel,
                        key=key, comparison=result, edges=expected, context=context, branches=branches(dst),
                        source_body_sha256=sha(body), target_body_sha256=sha(dst)))
    better = [w for w in windows if w["id"] == ident and w["evidence"] != str(evidence)]
    if better:  # the registry holds another packet's comparison under this id: it must be a complete match
        w, = better
        check((w["start"], w["end"]) == (s, ends[s]) and matches(w, dst), key)
        selected.append(w)
        return
    selected.append(dict(id=ident, target="node115", component="transport", dependency="rust-core",
                         label=f"Writer iterator cleanup model, original type unknown ({name})",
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
    funcs = extract(obj, "release|remaining|Task|Row|writer")

outer, task, iterator = 0x4c2f4a0, 0x4c2b990, 0x59d1b60
resume, panic, writer = 0x63f0a50, 0x64df4c0, 0x4c321d0


def edge(name, index):
    return funcs[name][1][index]["symbol"].removeprefix(".text.")


remaining = edge("release", 0)
guard = edge("release", 3)
check("remaining" in remaining and "Task" in guard, "outer edges")
check(edge("release", 2) == edge(guard, 1) and "writer" in edge(guard, 1), "writer edge")
row = edge(remaining, 3)
check(edge(remaining, 1) == edge(row, 1) and "RowTail" in edge(row, 1), "row edge")
for name in ("release", remaining):
    check(edge(name, -2) == "_Unwind_Resume" and "panic_in_cleanup" in edge(name, -1), name)
check(all(edge(n, i) == "_rjem_sdallocx" for n, i in
          [("release", 1), (guard, 0), (remaining, 0), (remaining, 2), (remaining, 4)]), "allocator")

lsda = {int(r["start_va"], 16): int(r["lsda_va"], 16)
        for r in csv.DictReader(fde.decode().splitlines(), delimiter="\t")
        if int(r["start_va"], 16) in (outer, iterator, 0x4cae7e0)}
for start, prefix in [(outer, "ff9b1501100e055200"), (iterator, "ff9b1901144e059b0100")]:
    expected = bytes.fromhex(prefix)
    check(elf[lsda[start]:lsda[start]+len(expected)] == expected, start)
    print(hex(start), hex(lsda[start]), prefix)
other = 0x4cae7e0
ops = {i.address: i for i in decoder.disasm(data(other), other)}
check(ops[0x4caf13d].op_str == "rdi, [rsp + 0x40]" and ops[0x4caf142].mnemonic == "call"
      and ops[0x4caf142].operands[0].imm == task, "second caller")
check(bytes.fromhex("940b05da1200") in elf[lsda[other]:lsda[other]+92], "second landing pad")
check(data(outer)[23:37] == funcs[guard][0][4:18], "normal guard")
check(data(task)[4:18] == bytes.fromhex("48b801000000000000804839c67f"), "unwind guard")
check(funcs[guard][0][4:18] == bytes.fromhex("48b802000000000000804839c67d"), "source guard")
for name, start, targets in [
    ("release", outer, [iterator, slot, writer, task, resume, panic]),
    (remaining, iterator, [slot, 0x59538f0, slot, 0x5945d60, slot, resume, panic]),
    (guard, task, [slot, writer]),
]:
    register(start, name, hex(start), targets, dict(lsda=lsda.get(start)))
    print(hex(start), [hex(t) for t in targets], records[-1]["comparison"]["non_relocation_difference_offsets"])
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
