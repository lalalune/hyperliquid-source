"""Check the two-slice cleanup and the tag load in its callee."""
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
shard = Path("research/byte-windows/foundation-wrap-tag.json")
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
    try:
        return (json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n").encode()
    except ValueError:
        raise ValueError("evidence value is not finite JSON")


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
    ident = f"node115-wrap-tag-{s:x}"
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
                         label=f"Ring drop layout model with 88-byte rows and two slice guards",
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
                        "-Clto=thin", "-Ccodegen-units=1", "-Cllvm-args=-inline-threshold=225", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        funcs = {}

        for obj in path.glob("probe.probe.*.rcgu.o"):
            funcs.update(extract(obj,"first|drop_in_place"))
        return funcs


source = (here / "probe.rs").read_text()
funcs = build(source)
s = 0x5b160b0
parent = 0x5ba49a0
callee = 0x57d8de0
body, rel = funcs["first"]
check([(x["offset"], x["kind"]) for x in rel] ==
      [(86, 4), (97, 4), (131, 9), (162, 4), (185, 9), (193, 4), (199, 9)], rel)
check(rel[0]["symbol"] == rel[1]["symbol"] == rel[3]["symbol"]
      and rel[2]["symbol"] == rel[4]["symbol"] == "_rjem_sdallocx"
      and rel[5]["symbol"] == "_Unwind_Resume" and rel[6]["symbol"].endswith("panic_in_cleanup"), rel)
check(relative[0x64df4c0] == 0x1680cab, "panic")
ops = {i.address: (i.mnemonic, i.op_str) for i in decoder.disasm(data(parent), parent)}
check(ops[0x5ba4c34] == ("mov", "rdi, r13") and ops[0x5ba4c37] == ("call", hex(s))
      and ops[0x5ba4c3f] == ("call", "0x63f0a50"), "caller")
key = rel[0]["symbol"].removeprefix(".text.")
inner, fields = funcs[key]
check(compare(inner, data(callee), fields)["relocation_qualified"], "slice")
check(slots(data(callee), callee, fields) == [0x57d8230, 0x63f0a50, 0x64df4c0, 0x64df4c0], "inner edges")
narrow = build(source.replace("tag: u64", "tag: u8"))
check(narrow["first"][0] == body, "outer control")
nbody, nfields = narrow[narrow["first"][1][0]["symbol"].removeprefix(".text.")]
diff = compare(nbody, data(callee), nfields)["non_relocation_difference_offsets"]
check(diff == [60, 61, 108, 109], diff)
print("narrow tag, outer unchanged, slice differences", diff)
with tempfile.TemporaryDirectory() as tmp:
    exe = str(Path(tmp) / "range_test")
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--test", str(here / "probe.rs"), "-o", exe], check=True)
    subprocess.run([exe, "--exact", "ring_ranges"], check=True, stdout=subprocess.PIPE)
print("range checks", 1 + sum(n*(n+1) for n in range(1, 33)))
register(s, "first", "two 88-byte row slices", [callee, callee, slot, callee, slot, 0x63f0a50, 0x64df4c0],
         dict(parent=parent, call=0x5ba4c37, slice=callee))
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
