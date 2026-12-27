"""Verify a complete B-tree search with four-word values."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['0 0x1d66a60 0 186 192', '1 0x1d65bc0 0 274 280', '4 0x35bf930 352 538 544', '5 0x1d665c0 0 626 632', '7 0x35bf030 0 802 808', 'local jumps 21', 'registered 1 338 338 338']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-tree-value32.json")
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
            if i.mnemonic.startswith("j")]


windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected = [], []
archive_data = bytearray()


def register(s, name, key, expected, context):
    body, rel = funcs[name]
    dst = data(s)
    ident = f"node115-tree-value32-{s:x}"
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
                         label=f"B-tree search with 16-byte keys and four-word values, original type unknown",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and local branches",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


def build(source):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "probe.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--crate-type", "staticlib", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=16", "-Csymbol-mangling-version=v0",
                        "-Cllvm-args=-inline-instr-cost=7", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        funcs = {}

        for obj in path.glob("probe.probe.*.rcgu.o"):
            funcs.update(extract(obj,"search_tree"))
        return funcs


source = (here / "probe.rs").read_text()


funcs = build(source)
s = 0x35bf930
calls = [(0x3902270, 0x3902299, "rdi, [rsp + 0x60]"),
         (0x3cc83c0, 0x3cc869f, "rdi, [rsp + 0x20]")]
for parent, pc, slot in calls:
    ops = {i.address: (i.mnemonic, i.op_str) for i in decoder.disasm(data(parent), parent)}
    check(ops[pc] == ("call", hex(s)), hex(pc))
    check(ops[pc-5 if parent == 0x3902270 else pc-10] == ("lea", slot), slot)
    if parent == 0x3902270:
        check(ops[pc+5] == ("cmp", "dword ptr [rsp + 0x60], 1"), "removal")
    else:
        check(ops[pc+10] == ("cmp", "byte ptr [rsp + 0x20], 0"), "entry")
starts = {i.address for i in decoder.disasm(data(s), 0)}
check(all(dest in starts for _, _, dest in branches(data(s))), "internal jumps")
controls = {}
for words, sibling in [(0, 0x1d66a60), (1, 0x1d65bc0), (4, s), (5, 0x1d665c0), (7, 0x35bf030)]:
    objects = funcs if words == 4 else build(source.replace("[u64; 4]", f"[u64; {words}]"))
    names = []
    for marker in ("5Immut", "3Mut"):
        name, = [k for k in objects if marker in k and "11search_tree" in k]
        body, refs = objects[name]
        check(not refs and body == data(sibling), (marker, words))
        names.append(name)
    length = 186 + 88 * words
    for pos, expected in [(33, length), (177, length+6), (196, length), (301, length+6)]:
        check(struct.unpack_from("<I", body, pos)[0] == expected, pos)
    key_base = 352 if words == 4 else 0
    key_offsets = [i.disp for i in decoder.disasm(body, 0)
                   if "rsi + rbx" in i.op_str or "rsi + r11" in i.op_str]
    check(key_offsets == [key_base + i for i in (0, 8, 1, 0, 1)], key_offsets)
    if sibling != s:
        check(any(w["start"] == sibling and w["end"] == ends[sibling] for w in windows), hex(sibling))
        diff = [i for i in range(len(body)) if body[i] != data(s)[i]]
        check(len(diff) == (87 if words == 5 else 91), diff)
        controls[hex(sibling)] = diff
    else:
        primary, alternate = names
    print(words, hex(sibling), key_base, length, length+6)
print("local jumps", len(branches(data(s))))
register(s, primary, "four-word values", [],
         dict(calls=calls, alternate=alternate, controls=controls))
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
