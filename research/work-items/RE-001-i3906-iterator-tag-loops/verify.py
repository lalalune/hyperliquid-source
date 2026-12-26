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

EXPECTED_OFFLINE_LOG_EXACT = ['2 0x2776f90 252 [97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 174, 175, 176, 177, 178, 179, 180, 222, 223, 224, 225, 226, 227, 228, 229]', '3 0x5948190 190 []', 'registered 4 394 370 366']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-iterator-tag-loops.json")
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
    ident = f"node115-iterator-tag-loops-{s:x}"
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
                         label=f"paired row iterator cleanup model, original type unknown ({name})",
                         source_kind=f"rustc 1.95.0 ThinLTO O{opt} unplaced compiler section",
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
def build(source, opt):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "probe.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--crate-type", "staticlib", "--emit=obj", f"-Copt-level={opt}", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=1", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        obj, = path.glob("probe.probe.*.rcgu.o")
        return extract(obj, "second|elements")


source = (here / "probe.rs").read_text()
sites = {
    0x2826700: [(0x2307f50,0x2308036), (0x231be40,0x231bf7a), (0x236c710,0x236ca14), (0x2b7ee50,0x2b7f04b)],
    0x5953a30: [(0x5962040,0x5962139)],
    0x59cf3f0: [(0x5b04130,0x5b04f0d), (0x5b1aa80,0x5b1ab66)],
}
for opt, child, starts in [(2, 0x2776f90, [0x2826700]), (3, 0x5948190, [0x5953a30, 0x59cf3f0])]:
    funcs = build(source, opt)
    body, fields = funcs["second"]
    check(len(body) == 68 and [(r["offset"],r["kind"]) for r in fields] == [(34,4),(62,9)]
          and fields[1]["symbol"] == "_rjem_sdallocx", fields)
    nested = fields[0]["symbol"].removeprefix(".text.")
    loop, rel = funcs[nested]
    target = data(child)
    check(len(loop) == len(target) and slots(target, child, rel) == [slot]
          and rel[0]["symbol"] == "_rjem_sdallocx" and rel[0]["kind"] == 9, rel)
    check(int.from_bytes(body[21:29], "little") * 81 % (1 << 64) == 1, "stride inverse")
    diff = compare(loop, target, rel)["non_relocation_difference_offsets"]
    print(opt, hex(child), len(loop), diff)
    if opt == 2:
        check(len(diff) == 37 and rel[0]["offset"] == 43, diff)
        left = list(decoder.disasm(loop, 0))
        right = list(decoder.disasm(target, 0))
        mismatches = [j for j,(a,b) in enumerate(zip(left,right,strict=True))
                      if (a.mnemonic,a.op_str) != (b.mnemonic,b.op_str) and "rip" not in a.op_str]
        check(mismatches == [22,23,33,34,43,44,54,55], mismatches)
        for j in mismatches[::2]:
            check(left[j].op_str == "rsi, 5" and left[j+1].op_str.startswith("rdi, qword ptr [r14")
                  and left[j].bytes == right[j+1].bytes and left[j+1].bytes == right[j].bytes, j)
    else:
        check(not diff and rel[0]["offset"] == 30, diff)
        register(child, nested, "paired row slice", [slot], dict(stride=648, opt=opt))
    for s in starts:
        for caller, pc in sites[s]:
            check(any(i.address == pc and i.mnemonic == "call" and i.operands[0].imm == s
                      for i in decoder.disasm(data(caller),caller)), pc)
        register(s, "second", "iterator", [child, slot], dict(sites=sites[s], stride=648, opt=opt,
                 loop_sha256=sha(loop), child_sha256=sha(target), loop_diff=diff, loop_fields=rel))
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
