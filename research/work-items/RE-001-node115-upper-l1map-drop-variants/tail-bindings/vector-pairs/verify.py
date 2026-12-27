"""Rebuild Rust drop glue from source and verify complete node115 FDEs."""
import csv
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone

sys.path.insert(0, "tools")
from byte_progress import compare, load_registry
from elf_index import sections

EXPECTED_OFFLINE_LOG_EXACT = ['start bytes raw non_field first second symbols offset', '0x23092a0 63 55 55 25 57 1 0', '0x230d020 49 41 41 21 43 1 63', '0x2782670 56 48 48 20 50 1 112', '0x2ee75d0 53 45 45 21 47 1 168', '0x302b940 56 48 48 28 50 1 221', '0x38fa050 56 48 48 24 50 1 277', '0x38fbf20 56 48 48 20 50 1 112', '0x3d0f000 56 48 48 28 50 1 221', '0x43565d0 56 48 48 24 50 1 277', '0x4dfa0b0 56 48 48 20 50 1 112', '0x594d920 48 42 40 20 42 2 333', '0x594f2a0 48 42 40 20 42 2 381', '0x5954580 49 43 41 21 43 1 63', '0x5957340 52 46 44 21 46 2 429']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
extract = runpy.run_path(str(here.parents[1] / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-vector-pairs.json")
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


def compile_pairs():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu",
                        "--edition=2021", "--crate-type", "staticlib", "--emit=obj",
                        "-C", "opt-level=3", "-C", "overflow-checks=true", "-C", "lto=thin",
                        "-C", "codegen-units=1", "-C", "save-temps", "--out-dir", tmp,
                        str(here / "probe.rs")], check=True)
        obj, = Path(tmp).glob("probe.probe.*.rcgu.o")
        return extract(obj, "drop_in_place.*probe..Pair")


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
rela = sec[".rela.dyn"]
got, = [slot for slot, kind, add in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8 and add == 0x635de30]
check(got == 0x64df4a0, "allocator")
groups = {}
for name, (body, rel) in sorted(compile_pairs().items()):
    check(len(rel) == 2 and all((r["kind"], r["addend"], r["width"], r["symbol"]) ==
          (9, -4, 4, "_rjem_sdallocx") for r in rel), name)
    ins = list(decoder.disasm(body, 0))
    edges = [i for i in ins if i.mnemonic in ("call", "jmp")]
    check(sum(i.size for i in ins) == len(body) and [i.mnemonic for i in edges] == ["call", "jmp"], name)
    for i, r in zip(edges, rel):
        check(i.operands[0].type == capstone.CS_OP_MEM and
              i.operands[0].mem.base == capstone.x86.X86_REG_RIP and
              i.disp_size == 4 and i.disp == 0 and i.address+i.disp_offset == r["offset"], name)
    names, previous = groups.setdefault(body, ([], rel))
    check(previous == rel, name)
    names.append(name)
check(len(groups) == 9 and sum(len(names) for names, _ in groups.values()) == 12, "inventory")
targets = [int(s, 16) for s in (here / "starts.txt").read_text().splitlines()]
check(len(targets) == 14 and sorted(set(targets)) == targets, "cohort")
windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected, offsets = [], [], {}
blob = bytearray()
print("start bytes raw non_field first second symbols offset")
for s in targets:
    end = ends[s]
    ident = f"node115-vector-pair-{s:x}"
    check(not any(w["start"] < end and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    dst = elf[s+shift:end+shift]
    (body, names, rel), = [(b, ns, rs) for b, (ns, rs) in groups.items()
                           if len(b) == len(dst) and compare(b, dst, rs)["relocation_qualified"]]
    check(slots(dst, s, rel) == [got, got], hex(s))
    check(not compare(bytes([dst[0]^1])+dst[1:], body, rel)["relocation_qualified"], "opcode control")
    for r in rel:
        bad = bytearray(dst)
        bad[r["offset"]] ^= 1
        check(compare(body, bad, rel)["relocation_qualified"] and slots(bad, s, rel) != [got, got],
              "slot control")
    if body not in offsets:
        offsets[body] = len(blob)
        blob.extend(body)
    off = offsets[body]
    result = compare(body, dst, rel)
    print(hex(s), len(body), result["raw_equal_bytes"], len(body)-8,
          *[r["offset"] for r in rel], len(names), off)
    records.append(dict(start=s, end=end, source_offset=off, symbols=names, relocations=rel,
                        allocator_slots=slots(dst, s, rel), comparison=result,
                        source_body_sha256=sha(body), target_body_sha256=sha(dst)))
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-core",
                         label=f"Two Rust buffer drops at {s:#x} (layout representative)",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=end, target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE, compiler symbol and two sized allocator references",
                         source=dict(path=str(archive), encoding="binary", offset=off,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))
check(len(offsets) == len(groups), "unused shape")
files = {archive: bytes(blob), evidence: encode(dict(target_sha256=sha(elf), records=records)),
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
        check(file.read_bytes() == data, file)
