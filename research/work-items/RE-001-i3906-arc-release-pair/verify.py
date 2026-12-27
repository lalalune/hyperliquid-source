"""Check compiler output, Arc release paths and indirect callers."""
import bisect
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x5a8c9f0 28 0x5a5a239 0x5a50a10 16 2944 [10, 30, 31, 77, 78]', '0x5a8e750 6 0x5a4c169 0x5a59fb0 24 536 [10, 30, 31, 77, 78]', 'registered 2 200 174 168']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-arc-release-pair.json")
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
    ident = f"node115-arc-release-pair-{s:x}"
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
                         label=f"Arc slow release ({key})",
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
                        "-Clto=thin", "-Ccodegen-units=2", "-Cllvm-args=-inline-threshold=225", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        funcs = {}

        for obj in path.glob("probe.probe.*.rcgu.o"):
            funcs.update(extract(obj,"drop_slow"))
        return funcs


funcs = build((here / "probe.rs").read_text())
starts = sorted(ends)


def references(address):
    found = []
    for opcode in (b"\xff\x15", b"\xff\x25"):
        pos = 0
        while True:
            pos = elf.find(opcode, pos + 1)
            if pos < 0:
                break
            pc = pos - shift
            if pc + 6 + struct.unpack_from("<i", elf, pos + 2)[0] != address:
                continue
            parent = starts[bisect.bisect_right(starts, pc) - 1]
            if not parent <= pc < ends[parent]:
                continue
            ops = list(decoder.disasm(data(parent), parent))
            for j, i in enumerate(ops):
                if i.address != pc:
                    continue
                check(i.mnemonic in ("call", "jmp") and i.address + i.size + i.disp == address, pc)
                dec = [o for o in ops[max(0, j-12):j] if o.mnemonic == "lock dec"]
                check(dec, pc)
                guard = ops[ops.index(dec[-1]) + 1]
                check(guard.mnemonic == "jne" and guard.operands[0].imm >= pc + i.size, pc)
                found.append((parent, pc, i.mnemonic, dec[-1].address))
    return found


for s, got, helper, offset, size, count, tail in [
    (0x5a8c9f0, 0x64e7270, 0x5a50a10, 16, 2944, 27, 0x5a5a239),
    (0x5a8e750, 0x64e72d8, 0x5a59fb0, 24, 536, 5, 0x5a4c169),
]:
    check(relative[got] == s, got)
    refs = references(got)
    check(sum(i[2] == "call" for i in refs) == count, refs)
    check([i[1] for i in refs if i[2] == "jmp"] == [tail], refs)
    name, = [k for k, (b, _) in funcs.items() if len(b) == 100 and b[10] == offset]
    body, rel = funcs[name]
    check([(r["offset"], r["kind"]) for r in rel] == [(12, 4), (48, 9), (88, 9), (96, 4)], rel)
    check(all("_rjem_sdallocx" in r["symbol"] for r in rel[1:3])
          and "_Unwind_Resume" in rel[-1]["symbol"], rel)
    ops = list(decoder.disasm(data(s), s))
    check([i.op_str for i in ops if i.mnemonic == "lock dec"] == ["qword ptr [rbx + 8]"] * 2, s)
    check([i.op_str for i in ops if i.mnemonic == "mov" and i.op_str.startswith("esi,")] ==
          [f"esi, {size:#x}"] * 2, size)
    other, = [b for k, (b, _) in funcs.items() if k != name and len(b) == 100]
    diff = compare(other, data(s), rel)["non_relocation_difference_offsets"]
    check(diff == [10, 30, 31, 77, 78], diff)
    print(hex(s), len(refs), hex(tail), hex(helper), offset, size, diff)
    register(s, name, f"Arc payload +{offset} allocation {size}", [helper, slot, slot, 0x63f0a50],
             dict(got=got, references=refs, payload_offset=offset, allocation=size,
                  helper_sha256=sha(data(helper))))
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
