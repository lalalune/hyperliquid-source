"""Check the VecDeque clone fold using a same-size width control."""
import csv
import os
import re
import shutil
import tomllib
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
shard = Path("research/byte-windows/foundation-deque-fold-width.json")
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
    out = []
    for i in decoder.disasm(body, 0):
        if i.mnemonic.startswith("j") and i.mnemonic != "jmp":
            check(bool(i.operands), 'operand-less jump')
            out.append((i.address, i.mnemonic, i.operands[0].imm))
    return out


windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected = [], []
archive_data = bytearray()


def register(s, name, key, expected, context):
    body, rel = funcs[name]
    dst = data(s)
    ident = f"node115-deque-fold-width-{s:x}"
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
                         label=f"Deque clone: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and decoder",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


def build(source):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "probe.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--crate-type", "bin", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=16", "-Csymbol-mangling-version=v0",
                        "-Cllvm-args=-inline-threshold=400", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        funcs = {}

        for obj in path.glob("probe.probe.*.rcgu.o"):
            funcs.update(extract(obj,"Iterator4fold|Iterator8try_fold"))
        return funcs


source = (here / "probe.rs").read_text()
funcs = build(source)
control = build(source.replace("Vec<u64>", "Vec<u32>").replace("size_of::<u64>", "size_of::<u32>"))
name, = [k for k in funcs if k.startswith("_RINvXs") and "Iterator4fold" in k and "map_fold" in k and "write_iter" in k]
body, rel = funcs[name]
alt, fields = control[name]
s = 0x2516380
prior = (here.parent / "RE-001-node115-deque-row-try-fold/bodies.bin").read_bytes()
check(sha(prior) == "99cb0a8b3ee78faaed9396f78fe02520a68d9823c900c000b8bcd91f32fc67f6", "prior")
check(body == prior[612:] and len(body) == len(alt) == 654, "same-size control")
check(any("Iterator8try_fold" in k and b == prior[:612] for k, (b, _) in funcs.items()), "sibling")
diff = compare(alt, data(s), fields)["non_relocation_difference_offsets"]
check(diff == [137, 194, 437, 497, 627, 641], diff)
print("narrow control", *diff)
layout = [(147, 9), (176, 9), (447, 9), (476, 9), (616, 2), (622, 9), (636, 9), (650, 9)]
for rows in (rel, fields):
    check([(r["offset"], r["kind"]) for r in rows] == layout, rows)
    for r, part in zip(rows, ["_rjem_malloc", "memcpy"]*2 + ["anon.", "add_overflow", "handle_error", "handle_error"]):
        check(part in r["symbol"], r)
rel[4]["symbol"] = rel[4]["symbol"].split(".llvm.")[0]
rela = sec[".rela.dyn"]
entries = list(struct.iter_unpack("<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]))
relative = {addr: target for addr, kind, target in entries if kind == 8}
for slot, target in [(0x64df480, 0x6355830), (0x64411a8, 0x4354fc),
                     (0x64df520, 0x1681da0), (0x64df498, 0x141e264)]:
    check(relative[slot] == target, slot)
info, = [k for a, k, _ in entries if a == 0x64df508]
sym = sec[".dynsym"]["offset"] + (info >> 32)*24
at = sec[".dynstr"]["offset"] + struct.unpack_from("<I", elf, sym)[0]
check((info & 0xffffffff) == 6 and elf[at:at+7] == b"memcpy\0", "copy import")
table = sec[".data.rel.ro"]
at = table["offset"] + 0x64411a8 - table["address"]
check(struct.unpack_from("<QQII", elf, at) == (0, 91, 141, 17), "location")
at = sec[".rodata"]["offset"] + 0x4354fc - sec[".rodata"]["address"]
check(elf[at:at+91].endswith(b"/core/src/iter/adapters/enumerate.rs"), "enumerate")
ops = {i.address: (i.mnemonic, i.op_str) for i in decoder.disasm(data(0x24f2b90), 0x24f2b90)}
check(ops[0x24f2e26] == ("call", "0x251a960"), "try_fold")
for site, arg, disp in [(0x24f2e79, 0x24f2e6f, 96), (0x24f2eaf, 0x24f2ea2, 144)]:
    check(ops[arg] == ("lea", f"rdi, [rsp + {disp:#x}]"), "iterator")
    check(ops[site-5] == ("lea", "rsi, [rsp + 0x38]"), "adapter")
    check(ops[site] == ("call", "0x2516380"), "fold")
check(ops[0x24f2e7e] == ("jmp", "0x24f2eb4"), "join")
register(s, name, "48-byte rows with eight-byte elements", [0x64df480, 0x64df508]*2 +
         [0x64411a8, 0x64df520, 0x64df498, 0x64df498], dict(caller=0x24f2b90,
         calls=[0x24f2e79, 0x24f2eaf], control_sha256=sha(alt), control_offsets=diff))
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
