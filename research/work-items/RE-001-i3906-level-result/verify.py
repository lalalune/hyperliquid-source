"""Test the limits of row composition inference in the two level readers."""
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


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
import subprocess
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-level-result.json")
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
    ident = f"node115-level-result-{s:x}"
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
                         label=f"Result with 136-byte deque rows and a boxed error model, original type unknown",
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
                        "-Cllvm-args=-inline-threshold=225", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        funcs = {}

        for obj in path.glob("probe.probe.*.rcgu.o"):
            funcs.update(extract(obj,"first|drop_in_place"))
        return funcs


source = (here / "probe.rs").read_text()


def result(code):
    objects = build(code)
    key, = [k for k in objects if "6Result" in k and "5L1Map" in k and objects[k][0]]
    body, rel = objects[key]
    check([(x["offset"], x["kind"]) for x in rel] ==
          [(82, 9), (157, 4), (208, 4), (227, 4), (252, 9), (296, 9), (304, 4)], rel)
    check(all(rel[i]["symbol"] == "_rjem_sdallocx" for i in (0, 4, 5))
          and "VecDeque" in rel[1]["symbol"] and "IntoIter" in rel[2]["symbol"]
          and "3std2io" in rel[3]["symbol"] and rel[-1]["symbol"] == "_Unwind_Resume", rel)
    io, refs = objects[rel[3]["symbol"].removeprefix(".text.")]
    check(compare(io, data(0x2df7230), refs)["relocation_qualified"]
          and slots(data(0x2df7230), 0x2df7230, refs) == [slot]*4+[0x63f0a50], "io")
    return key, (body, rel)


name, pair = result(source)
funcs = {name: pair}
body, rel = pair
for words, vectors in [(5, 4), (11, 2)]:
    variant = source.replace("[u64; 8], [Vec<u64>; 3]", f"[u64; {words}], [Vec<u64>; {vectors}]")
    other, fields = result(variant)[1]
    check(other == body and fields[1]["symbol"] != rel[1]["symbol"]
          and fields[2]["symbol"] != rel[2]["symbol"], words)
    print("key bytes", words*8, "vectors", vectors, "same body", len(other))
wide = build(source.replace("[u64; 8]", "[u64; 9]"))
larger, = [len(pair[0]) for key, pair in wide.items() if "5L1Map" in key and "6Result" in key and pair[0]]
check(larger == 302, larger)
print("144-byte control", larger)
deque, tree = 0x24fa0d0, 0x2480ed0
deq = {i.address: i for i in decoder.disasm(data(deque), 0)}
for pos in (118, 150, 197, 245):
    check(deq[pos].mnemonic == "lea" and deq[pos].operands[1].mem.disp == 136, pos)
calls = [i.op_str for i in decoder.disasm(data(tree), tree) if i.mnemonic == "call"]
check(calls[:2] == ["0x244a820"]*2, "tree")
for s, parent, pc in [(0x2dedc50, 0x2d73e10, 0x2d744e7), (0x2def020, 0x2d6f880, 0x2d6ff57)]:
    for start in (parent, deque, tree):
        check(any(w["start"] == start and w["end"] == ends[start] for w in windows), hex(start))
    ops = list(decoder.disasm(data(parent), parent))
    sites = [pc + 15*i for i in range(4)]
    for call, offset in zip(sites, (112, 80, 112, 80)):
        j = next(j for j, i in enumerate(ops) if i.address == call)
        check(ops[j].mnemonic == "call" and ops[j].op_str == hex(s), hex(call))
        check(ops[j-1].mnemonic == "lea" and ops[j-1].op_str == f"rdi, [rsp + {hex(offset)}]", hex(call))
    print(hex(s), hex(parent), "calls", len(sites))
    register(s, name, "136-byte row composition", [slot, deque, tree, 0x2df7230, slot, slot, 0x63f0a50],
             dict(parent=parent, sites=sites, tree_next=0x244a820))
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
    elif file == shard:
        live_doc = json.loads(file.read_bytes())
        exp_doc = json.loads(data)
        check(live_doc.get("schema_version") == exp_doc.get("schema_version") and len(live_doc["windows"]) == len(exp_doc["windows"]), file)
        for live, exp in zip(live_doc["windows"], exp_doc["windows"]):
            orig = live
            while isinstance(orig.get("prior_candidate"), dict) and evidence.parent.name not in str(orig.get("evidence", "")):
                orig = orig["prior_candidate"]
            check((live["id"], live["start"], live["end"], live["target_body_sha256"]) == (exp["id"], exp["start"], exp["end"], exp["target_body_sha256"]), file)
            check(orig == exp, file)
    else:
        check(file.read_bytes() == data, file)
