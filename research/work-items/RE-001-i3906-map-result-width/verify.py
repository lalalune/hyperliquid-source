"""Check error, deque and tree bindings in two 96-byte-row results."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x1da9ac0 0x1dd23b3 0x1dd23c2 control [129, 133] tree 0x2442070', '0x1daa7e0 0x1dc6b33 0x1dc6b42 control [129, 133] tree 0x2442070', 'registered 2 492 458 452']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-map-result-width.json")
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
    ident = f"node115-map-result-width-{s:x}"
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
                         label=f"Result with 96-byte deque rows and a boxed error model, original type unknown",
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
                        "-Clto=thin", "-Ccodegen-units=4", "-Csymbol-mangling-version=v0",
                        "-Cllvm-args=-inline-cold-callsite-threshold=90", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        funcs = {}

        for obj in path.glob("probe.probe.*.rcgu.o"):
            funcs.update(extract(obj,"first|drop_in_place"))
        return funcs


source = (here / "probe.rs").read_text()


def entry(code):
    objects = build(code)
    name, = [k for k in objects if "5Entry" in k and "6Result" in k]
    body, rel = objects[name]
    check([(x["offset"], x["kind"]) for x in rel] ==
          [(41, 4), (145, 9), (199, 4), (234, 9), (242, 4)], rel)
    check("4Code" in rel[0]["symbol"] and "dying_next" in rel[2]["symbol"]
          and rel[1]["symbol"] == rel[3]["symbol"] == "_rjem_sdallocx"
          and rel[-1]["symbol"] == "_Unwind_Resume", name)
    cleanup, fields = objects[rel[0]["symbol"].removeprefix(".text.")]
    check(compare(cleanup, data(0x1daeb80), fields)["relocation_qualified"], "error layout")
    return name, (body, rel)


name, pair = entry(source)
funcs = {name: pair}
control, fields = entry(source.replace("[u64; 11]", "[u64; 4]"))[1]
edges = [0x1daeb80, slot, 0x2442070, slot, 0x63f0a50]
check(compare(control, data(0x1d9bf00), fields)["relocation_qualified"], "40-byte control")
other = slots(data(0x1d9bf00), 0x1d9bf00, fields)
check(other == [edges[0], slot, 0x2444fa0, slot, edges[-1]], other)
for dest in (edges[0], edges[2], other[2]):
    check(any(w["start"] == dest and w["end"] == ends[dest] for w in windows), hex(dest))
for s, parent, pc in [(0x1da9ac0, 0x1dd1f80, 0x1dd23b3), (0x1daa7e0, 0x1dc6700, 0x1dc6b33)]:
    ops = list(decoder.disasm(data(parent), parent))
    for call in (pc, pc + 15):
        j = next(j for j, i in enumerate(ops) if i.address == call)
        check(ops[j].mnemonic == "call" and ops[j].op_str == hex(s), hex(call))
        check(ops[j-1].mnemonic == "lea" and ops[j-1].op_str == "rdi, [rsp + 0x78]", hex(call))
    diff = compare(control, data(s), fields)["non_relocation_difference_offsets"]
    check(diff == [129, 133], diff)
    print(hex(s), hex(pc), hex(pc + 15), "control", diff, "tree", hex(edges[2]))
    register(s, name, "96-byte rows, fixed error branch", edges, dict(parent=parent, sites=[pc, pc+15]))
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
