"""Verify two map drops and their distinct cleanup destinations."""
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
shard = Path("research/byte-windows/foundation-store-prefix.json")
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
    check(s + shift >= 0, "function start before ELF")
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
    ident = f"node115-store-prefix-{s:x}"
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
                         label=f"Two deque/tree stores after 64 bytes in a 160-byte row, original type unknown",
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
                        "--crate-type", "staticlib", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=4", "-Csymbol-mangling-version=v0", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        funcs = {}

        for obj in path.glob("probe.probe.*.rcgu.o"):
            funcs.update(extract(obj,"first|drop_in_place"))
        return funcs


source = (here / "probe.rs").read_text()
funcs = build(source)
body, rel = funcs["first"]
check([(x["offset"], x["kind"]) for x in rel] ==
      [(100, 9), (151, 4), (274, 9), (311, 4), (344, 4), (352, 4), (358, 9)], rel)
check(rel[0]["symbol"] == rel[2]["symbol"] == "_rjem_sdallocx"
      and "IntoIterAhj20" in rel[1]["symbol"] and "IntoIterAhj14" in rel[3]["symbol"]
      and rel[5]["symbol"] == "_Unwind_Resume" and rel[6]["symbol"].endswith("panic_in_cleanup"), rel)
check(relative[0x64df4c0] == 0x1680cab, "panic")
cleanup, extra = funcs[rel[4]["symbol"].removeprefix(".text.")]
control, fields = build(source.replace("[u64; 8]", "[u64; 4]").replace("[(); 160]", "[(); 128]"))["first"]
delta = [15, 27, 36, 40, 91, 176, 185, 194, 198, 252, 339]
check([i for i, (x, y) in enumerate(zip(body, control)) if x != y] == delta, delta)
for s, sibling, target, sites in [
        (0x3d57260, 0x3d560d0, 0x3d540e0, [(0x3d59470, 0x3d594b0), (0x3d59470, 0x3d594ff),
                                            (0x3d5e200, 0x3d5e2b0), (0x3d5e200, 0x3d5e39f)]),
        (0x3d8c110, 0x3d89580, 0x3d82690, [(0x36d9b60, 0x36d9b90), (0x36d9b60, 0x36d9bf0)])]:
    for parent, pc in sites:
        ops = list(decoder.disasm(data(parent), parent))
        j = next(j for j, i in enumerate(ops) if i.address == pc)
        check(ops[j].mnemonic == "call" and ops[j].op_str == hex(s), hex(pc))
        check(ops[j-2].mnemonic == "lea" and ops[j-2].operands[1].mem.disp == 160, hex(pc))
    edges = [slot, 0x3911120, slot, 0x39094e0, target, 0x63f0a50, 0x64df4c0]
    check(compare(control, data(sibling), fields)["relocation_qualified"]
          and slots(data(sibling), sibling, fields) == edges, hex(sibling))
    check(compare(cleanup, data(target), extra)["relocation_qualified"]
          and slots(data(target), target, extra) == [slot, 0x39094e0], hex(target))
    print(hex(s), "sites", len(sites), "stride 160", "cleanup", hex(target), "control", hex(sibling))
    register(s, "first", "two stores after 64 bytes", edges, dict(sites=sites, sibling=sibling))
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
