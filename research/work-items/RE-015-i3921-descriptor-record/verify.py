"""Check the block callback releases in HyperEVM."""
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

def _strict_object_pairs_268_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/info-api-descriptor-record.json")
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
    ident = f"node115-descriptor-record-{s:x}"
    # A window of another packet may cover the same complete function; it must be the
    # same extent and body, and then this packet records the bytes without registering them.
    others = [w for w in windows if w["start"] < ends[s] and s < w["end"] and w["id"] != ident]
    check(all(w["start"] == s and w["end"] == ends[s] and w["target_body_sha256"] == sha(dst)
              for w in others), hex(s))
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
    if not others:
        selected.append(dict(id=ident, target="node115", component="info-api", dependency="rust-core",
                             label=f"descriptor stream record cleanup model, original type unknown ({name})",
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
                        "-Clto=thin", "-Ccodegen-units=1", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        obj, = path.glob("probe.probe.*.rcgu.o")
        return extract(obj, "second|rows|Vec|Row")


s, child, row = 0x474dde0, 0x474dae0, 0x474e140
source = (here / "probe.rs").read_text()
funcs = build(source)
body, fields = funcs["second"]
check(len(body) == 58 and [(r["offset"], r["kind"]) for r in fields] == [(32, 4), (53, 9)]
      and fields[1]["symbol"] == "_rjem_sdallocx", fields)
nested = fields[0]["symbol"].removeprefix(".text.")
vec, rel = funcs[nested]
prior, = [w for w in windows if w["start"] == child and w["end"] == ends[child]]
src = prior["source"]
off = src["offset"]
old = Path(src["path"]).read_bytes()[off:off+src["length"]]
check(sha(old) == src["body_sha256"] and old == data(child), child)
check(len(vec) == 192 and compare(vec, old, rel)["relocation_qualified"], nested)
refs = slots(old, child, rel)
check(refs == [row, slot, row, slot, 0x63f0a50, 0x64df4c0], refs)
check(rel[0]["symbol"] == rel[2]["symbol"], rel)
calls = []
for a, pc, step in [(0x4744b60, 0x474612c, "r14, [r15 + 0x50]"),
                    (row, 0x474e239, "r15, [rdi + 0x50]"),
                    (0x474e6c0, 0x474e839, "r14, [rdi + 0x50]"),
                    (0x474ea90, 0x474eb1c, "r12, [rbx + 0x50]")]:
    ops = list(decoder.disasm(data(a), a))
    j, = [j for j,i in enumerate(ops) if i.address == pc and i.mnemonic == "call" and i.operands[0].imm == s]
    check(any(i.mnemonic == "lea" and i.op_str == step for i in ops[j-2:j]), pc)
    calls.append([a, pc, step])
    print(hex(a), hex(pc), step)
control = build(source.replace("[usize; 4], Vec<Row>, [usize; 2]", "[usize; 3], Vec<Row>, [usize; 3]"))["second"][0]
diff = [i for i,(x,y) in enumerate(zip(body, control, strict=True)) if x != y]
check(diff == [30] and control[30] == 32 and body[30] == 40, diff)
print(prior["id"], [hex(x) for x in refs], "control", diff)
register(s, "second", "80-byte descriptor model", [child, slot],
         dict(calls=calls, nested_symbol=nested, prior_window=prior["id"], references=refs,
              vec_sha256=sha(vec), control_diff=diff))
print("registered", len(records), len(archive_data),
      sum(r["comparison"]["raw_equal_bytes"] for r in records),
      sum(r["comparison"]["equal_non_relocation_bytes"] for r in records))
files = {archive: archive_data, evidence: encode(dict(target_sha256=sha(elf), records=records)),
         shard: encode(dict(schema_version=1, windows=selected))}
db = json.loads(index.read_bytes(), object_pairs_hook=_strict_object_pairs_268_0134)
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
