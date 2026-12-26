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

EXPECTED_OFFLINE_EXACT = ['104-byte pair 488b47104889c148f7d97003720ac34883c718e900000000488b7f18486bf06831d2ff2500000000 488b47104889c148f7d971094883c718e90bb9a8ff7310488b7f18486bf06831d2ff25b941af03c3', '0x2306500 0x2470ac0 node115-rsc-2470ac0 [592, 592, 592, 496, 592] [67, 68, 69, 70, 72, 73, 74, 270, 271, 272, 274, 500, 501, 502, 503, 505, 506, 507]', '0x594fb00 0x52431f0 node115-rsc-52431f0 [592, 592, 592, 496, 592] [67, 68, 69, 70, 72, 73, 74, 270, 271, 272, 274, 500, 501, 502, 503, 505, 506, 507]', 'registered 2 88 74 72']

def offline_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-map-pair-48.json")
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
    ident = f"node115-map-pair-48-{s:x}"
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
                         label=f"Map or pair release model, original type unknown ({name})",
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
    funcs = extract(obj, "first|second|tree")

body, fields = funcs["first"]
check(len(body) == 44 and [(r["offset"], r["kind"]) for r in fields] == [(20, 4), (40, 9)]
      and fields[1]["symbol"] == "_rjem_sdallocx", fields)
nested = fields[0]["symbol"].removeprefix(".text.")
tree, rel = funcs[nested]
control, _ = funcs["second"]
wide = data(0x29eb2c0)
check(len(control) == len(wide) == 40 and control[10:12] == bytes.fromhex("7003")
      and wide[10:12] == bytes.fromhex("7109"), "wide pair guard")
print("104-byte pair", control.hex(), wide.hex())

for s, child, location in [(0x2306500, 0x2470ac0, 0x642fba8), (0x594fb00, 0x52431f0, 0x64a36e8)]:
    target = data(child)
    prior, = [w for w in windows if w["start"] == child and w["end"] == ends[child]]
    src = prior["source"]
    off = src["offset"]
    old = Path(src["path"]).read_bytes()[off:off+src["length"]]
    check(sha(old) == src["body_sha256"] and old == target, child)
    check(len(tree) == len(target) == 845 and [r["offset"] for r in rel] == [51, 690, 781, 824, 831, 837], rel)
    refs = slots(target, child, rel)
    check(refs == [slot]*4 + [location, 0x64df830], refs)
    result = compare(tree, target, rel)
    diff = result["non_relocation_difference_offsets"]
    check(len(diff) == 18 and diff[0] == 67, diff)
    ops = list(decoder.disasm(target, child))
    sizes = [i.operands[1].imm for i in ops if i.mnemonic == "mov" and i.op_str.startswith("esi, 0x")]
    check(set(sizes) == {496, 592}, sizes)
    register(s, "first", "48-byte pair", [child, slot],
             dict(nested_symbol=nested, prior_window=prior["id"], nested_sha256=sha(tree),
                  tree_differences=diff, tree_references=refs, sizes=sizes))
    print(hex(s), hex(child), prior["id"], sizes, diff)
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
