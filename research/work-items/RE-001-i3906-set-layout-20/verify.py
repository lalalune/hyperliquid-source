"""Rebuild a standard library set release and check both caller paths."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['[u32; 5] 52 []', '[u8; 16] 47 None', '[u8; 24] 52 [8, 12, 13]', '0x2962aa0 0x2967186 0x29ef520', '0x29f0bd0 0x29f0cb2 0x29ef520', 'registered 1 52 48 48']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-set-layout-20.json")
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
    ident = f"node115-set-layout-20-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-std",
                         label=f"HashSet release, 20-byte layout model, original type unknown ({name})",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and destinations",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


def build(element):
    src = (here / "probe.rs").read_text()
    check(src.count("[u8; 20]") == 1, "element")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "probe.rs").write_text(src.replace("[u8; 20]", element))
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--crate-type", "staticlib", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                        "-Cpasses=argpromotion", "-Clto=thin", "-Ccodegen-units=1", "-Csave-temps", "probe.rs"],
                       check=True, cwd=tmp)
        obj, = path.glob("probe.probe.*.rcgu.o")
        result = extract(obj, "destroy|consume")
        name, = [n for n in result if "destroy" in n]
        check(result["consume"][1][0]["symbol"].removeprefix(".text.") == name, "source edge")
        return name, result[name]


s = 0x29ef520
slot = 0x64df4a0
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
check(relative[slot] == 0x635de30, "allocator")
check(len(data(s)) == 52 and data(s)[45:47] == b"\xff\x25", "tail")
name, compiled = build("[u8; 20]")
funcs = {name: compiled}
body, reloc = compiled
check(reloc == [dict(offset=47, kind=9, width=4, addend=-4, symbol="_rjem_sdallocx")], reloc)
controls = []
for ty in ("[u32; 5]", "[u8; 16]", "[u8; 24]"):
    _, (candidate, fields) = build(ty)
    equal = candidate == body and fields == reloc
    check(equal == (ty == "[u32; 5]"), ty)
    diff = None
    if len(candidate) == 52:
        diff = compare(candidate, data(s), fields)["non_relocation_difference_offsets"]
    controls.append(dict(element=ty, length=len(candidate), different_offsets=diff, sha256=sha(candidate)))
    print(ty, len(candidate), diff)
check([c["length"] for c in controls] == [52, 47, 52] and controls[-1]["different_offsets"] == [8, 12, 13],
      "width controls")

sites = []
for caller, site in [(0x2962aa0, 0x2967186), (0x29f0bd0, 0x29f0cb2)]:
    ops = {i.address: i for i in decoder.disasm(data(caller), caller)}
    call = ops[site]
    check(call.mnemonic == "call" and call.operands[0].imm == s, site)
    sites.append(dict(caller=caller, site=site))
    print(hex(caller), hex(site), hex(s))
parent = data(caller)
check(ops[caller+212].op_str == "rdi, qword ptr [rbx + 0x3f0]" and
      ops[caller+219].op_str == "rsi, qword ptr [rbx + 0x3f8]", "cleanup inputs")
check(ops[caller+33].op_str == ops[caller+219].op_str and
      ops[caller+70].op_str == ops[caller+212].op_str, "normal inputs")
check(parent[45:68] == data(s)[5:28] and parent[77:92] == data(s)[30:45], "inline arithmetic")
release = ops[caller+92]
check(release.mnemonic == "call" and release.address+release.size+release.disp == slot, "normal release")
lsda, = [int(row["lsda_va"], 16) for row in csv.DictReader(fde.decode().splitlines(), delimiter="\t")
         if int(row["start_va"], 16) == caller]
check(elf[lsda:lsda+10] == bytes.fromhex("ff9b1d01190805bd0100"), "cleanup landing pad")
check(ops[caller+8].mnemonic == "call" and ops[caller+189].op_str == "r14, rax", "unwind")
register(s, name, "20-byte bucket", [slot], dict(sites=sites, controls=controls, lsda=lsda))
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
