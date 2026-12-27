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

EXPECTED_OFFLINE_LOG_EXACT = ['start layout bytes raw non_field disp_offset vtable_candidates source_offset', '0x1464ce0 Data 31 27 27 26 - 0', '0x174ddf0 Bytes 27 23 23 22 - 31', '0x1792a30 Bytes 27 23 23 22 - 31', '0x17a9800 Bytes 27 23 23 22 - 31', '0x230c030 Offset 26 22 22 21 0x642dae0 58', '0x2437d50 Offset 26 22 22 21 0x642ff70 58', '0x25f9e60 Offset 26 22 22 21 0x6433788,0x6433aa8 58', '0x2aafca0 Bytes 27 23 23 22 - 31', '0x2c95ed0 Bytes 27 23 23 22 - 31', '0x2dfa590 Offset 26 22 22 21 0x6452c28 58', '0x44e1a90 Offset 26 22 22 21 0x648d380 58', '0x4754fe0 Data 31 27 27 26 - 0', '0x50f0900 Offset 26 22 22 21 0x64a1c98 58', '0x51c3e50 Offset 26 22 22 21 0x64a3a78,0x64a3db0 58', '0x5a4dd70 Offset 26 23 22 21 0x64ba888 58']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
extract = runpy.run_path(str(here.parents[1] / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-tagged-buffers.json")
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


def compile_drops():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu",
                        "--edition=2021", "--crate-type", "staticlib", "--emit=obj",
                        "-C", "opt-level=3", "-C", "overflow-checks=true", "-C", "lto=thin",
                        "-C", "codegen-units=1", "-C", "save-temps", "--out-dir", tmp,
                        str(here / "probe.rs")], check=True)
        obj, = Path(tmp).glob("probe.probe.*.rcgu.o")
        return extract(obj, "drop_in_place.*probe[.][.]")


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
relative = {slot: add for slot, kind, add in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
got, = [slot for slot, add in relative.items() if add == 0x635de30]
check(got == 0x64df4a0, "allocator slot")
targets = [int(line, 16) for line in (here / "starts.txt").read_text().splitlines()]
check(len(targets) == 15 and sorted(set(targets)) == targets, "cohort")
refs = {s: [] for s in targets}
ro = sec[".data.rel.ro"]
for slot, add in relative.items():
    if add not in refs:
        continue
    delta = slot - ro["address"]
    check(0 <= delta <= ro["size"]-32, slot)
    size, align = struct.unpack_from("<QQ", elf, ro["offset"]+delta+8)
    method = relative[slot+24]
    check((size, align) == (56, 8) and method in ends, hex(slot))
    refs[add].append(dict(slot=slot, size=size, align=align, method=method))


def inspect_drop(layout, body, rel):
    # tag width, lower bound, count offset, pointer offset, log2(stride)
    width, bound, count, pointer, scale = {
        "Bytes": (1, 10, 16, 8, 0),
        "Data": (4, 2, 8, 16, 5),
        "Offset": (0, 0, 32, 40, 3),
    }[layout]
    ins = list(decoder.disasm(body, 0))
    expected = (["cmp", "jb"] if width else []) + ["mov", "test", "je", "mov"]
    expected += (["shl"] if scale else []) + ["xor", "jmp", "ret"]
    check([i.mnemonic for i in ins] == expected and ins[-1].address == len(body)-1, layout)
    for i in ins:
        if i.mnemonic in ("jb", "je"):
            check(i.operands[0].imm == ins[-1].address, "branch destination")
    if width:
        tag, limit = ins[0].operands
        check(tag.size == width and tag.mem.base == capstone.x86.X86_REG_RDI
              and tag.mem.disp == 0 and limit.imm == bound, "tag")
    k = 2 if width else 0
    for i, reg, disp in [(ins[k], "rsi", count), (ins[k+3], "rdi", pointer)]:
        dst, src = i.operands
        check(i.reg_name(dst.reg) == reg and src.mem.base == capstone.x86.X86_REG_RDI
              and src.mem.disp == disp and src.size == 8, "buffer field")
    check(ins[k+1].op_str == "rsi, rsi" and ins[-3].op_str == "edx, edx", "count and flags")
    if scale:
        check(ins[-4].op_str == f"rsi, {scale}", "stride")
    jump = ins[-2]
    r, = rel
    check((r["kind"], r["addend"], r["width"], r["symbol"]) == (9, -4, 4, "_rjem_sdallocx"), r)
    check(jump.operands[0].mem.base == capstone.x86.X86_REG_RIP and jump.disp == 0 and
          jump.disp_size == 4 and jump.address+jump.disp_offset == r["offset"], "displacement")
    return [i.address+1 for i in ins if i.mnemonic in ("jb", "je")]


objects = {}
for name, (body, rel) in compile_drops().items():
    layout = name.split("probe..")[1].split("$")[0]
    check(layout not in objects, name)
    objects[layout] = name, body, rel, inspect_drop(layout, body, rel)
check(len(objects) == 3, "inventory")
windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected, offsets = [], [], {}
blob = bytearray()
print("start layout bytes raw non_field disp_offset vtable_candidates source_offset")
for s in targets:
    end = ends[s]
    ident = f"node115-tagged-buffer-{s:x}"
    check(not any(w["start"] < end and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    dst = elf[s+shift:end+shift]
    (layout, name, body, rel, branches), = [
        (key, *value) for key, value in objects.items()
        if len(value[1]) == len(dst) and compare(value[1], dst, value[2])["relocation_qualified"]]
    check(bool(refs[s]) == (layout == "Offset"), hex(s))
    check(slots(dst, s, rel) == [got], hex(s))
    for pos in [0, *branches]:
        bad = bytearray(dst)
        bad[pos] ^= 1
        check(not compare(body, bad, rel)["relocation_qualified"], "branch or opcode control")
    field = rel[0]["offset"]
    bad = bytearray(dst)
    bad[field] ^= 1
    check(compare(body, bad, rel)["relocation_qualified"] and slots(bad, s, rel) != [got], "slot control")
    if layout not in offsets:
        offsets[layout] = len(blob)
        blob.extend(body)
    off = offsets[layout]
    result = compare(body, dst, rel)
    print(hex(s), layout, len(body), result["raw_equal_bytes"], len(body)-4, field,
          ",".join(hex(x["slot"]) for x in refs[s]) or "-", off)
    records.append(dict(start=s, end=end, layout=layout, symbol=name, source_offset=off,
                        relocations=rel, comparison=result, vtable_candidates=refs[s],
                        source_body_sha256=sha(body), target_body_sha256=sha(dst)))
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-core",
                         label=f"Rust {layout} buffer drop at {s:#x} (layout representative)",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=end, target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE, compiler symbol, checked return branches and allocator slot",
                         source=dict(path=str(archive), encoding="binary", offset=off,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))
check(len(offsets) == 3 and sum(map(len, refs.values())) == 10, "inventory")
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
