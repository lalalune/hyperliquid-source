"""Replay the deque collection layout and two alignment controls."""

EXPECTED_OFFLINE_EXACT = ['alignment 2 differences [312, 750]', 'alignment 8 differences [312, 750]', 'caller 0x23a61c0 call 0x23a61ec collector 0x237dab0', 'registered 1 797 777 777']

def offline_exact_mismatch(value):
    return None if list(value) == EXPECTED_OFFLINE_EXACT else 'offline.log'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if offline_exact_mismatch((_packet / 'offline.log').read_text().splitlines()):
        raise SystemExit('offline.log exact mismatch')

_exact_packet_check()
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
shard = Path("research/byte-windows/foundation-ring-alignment.json")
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
    ident = f"node115-ring-alignment-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-alloc",
                         label=f"VecDeque into Vec, 56-byte rows aligned to 4, original type unknown",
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


base = here.parent / "RE-001-node115-alloc-unit-split"
program = runpy.run_path(str(base / "gen.py"))["program"]
common = (base / "src/common.rs").read_text().split("pub use std::collections", 1)[1]
module = ("mod common {\n" + (here / "probe.rs").read_text() +
          "\npub use std::collections" + common + "\n}")


def collect(align):
    word = f"u{8 * align}"
    job = dict(others=True, ops=["ring"],
               types=[[word, f"[{word}; {56 // align - 1}]"], ["u64", "[u64; 1]"]])
    source = program(job).replace('#[path = "../common.rs"]\nmod common;', module)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "probe.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--crate-type", "bin", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=2", "-Csymbol-mangling-version=v0",
                        "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        candidates = [(key, pair) for obj in path.glob("probe.probe.*.rcgu.o")
                      for key, pair in extract(obj, "from_iter").items()
                      if "vec_deque" in key and "SpecFromIterNested" in key and len(pair[0]) == 797]
        unique, = candidates
        return unique


s = 0x237dab0
parent = 0x23a61c0
ops = {i.address: (i.mnemonic, i.op_str) for i in decoder.disasm(data(parent), parent)}
for pc, expected in [(0x23a61e2, ("lea", "rdi, [rsp + 0x18]")),
                     (0x23a61e7, ("lea", "rsi, [rsp + 0x40]")),
                     (0x23a61ec, ("call", hex(s))),
                     (0x23a61f1, ("mov", "r15, qword ptr [rsp + 0x28]"))]:
    check(ops[pc] == expected, hex(pc))
edges = [0x64df498, 0x64df480, slot, slot, 0x63f0a50]
check([relative[x] for x in edges[:4]] == [0x141e264, 0x6355830, 0x635de30, 0x635de30], edges)
name, (body, rel) = collect(4)
funcs = {name: (body, rel)}
check([(r["offset"], r["kind"]) for r in rel] == [(41, 9), (67, 9), (716, 9), (785, 9), (793, 4)], rel)
check(rel[0]["symbol"].endswith("handle_error") and [r["symbol"] for r in rel[1:]] ==
      ["_rjem_malloc", "_rjem_sdallocx", "_rjem_sdallocx", "_Unwind_Resume"], rel)
for alignment in (2, 8):
    _, (other, fields) = collect(alignment)
    diff = [i for i, pair in enumerate(zip(body, other)) if pair[0] != pair[1]]
    check(fields == rel and diff == [312, 750], diff)
    check(all(body[i] == 4 and other[i] == alignment for i in diff), alignment)
    print("alignment", alignment, "differences", diff)
print("caller", hex(parent), "call", hex(0x23a61ec), "collector", hex(s))
register(s, name, "56-byte rows, alignment 4", edges, dict(parent=parent, call=0x23a61ec))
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
