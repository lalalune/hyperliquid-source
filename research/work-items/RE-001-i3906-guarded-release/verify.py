"""Compare a guarded release model and check the observed direct callers."""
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

EXPECTED_OFFLINE_EXACT = ['O3 38 None', 'placement 50 [17, 18, 19, 20, 21, 22, 23, 27, 28, 29, 30, 31, 32]', "0x22cffa0 0x22d011a ['rdi, qword ptr [r14]', 'rsi, qword ptr [r14 + 8]']", "0x22d02d0 0x22d0c81 ['rsi, qword ptr [rax + 8]', 'rdi, r12']", "0x22d0ca0 0x22d16db ['rsi, qword ptr [rax + 8]', 'rdi, r15']", "0x22d16f0 0x22d20a1 ['rsi, qword ptr [rax + 8]', 'rdi, r12']", "0x22d20c0 0x22d2a71 ['rsi, qword ptr [rax + 8]', 'rdi, r12']", "0x22d2a90 0x22d3484 ['rsi, qword ptr [rax + 8]', 'rdi, r15']", "0x22d34a0 0x22d3e51 ['rsi, qword ptr [rax + 8]', 'rdi, r12']", "0x22d3e70 0x22d4821 ['rsi, qword ptr [rax + 8]', 'rdi, r12']", "0x22d4840 0x22d51f1 ['rsi, qword ptr [rax + 8]', 'rdi, r12']", "0x22d5210 0x22d5bc1 ['rsi, qword ptr [rax + 8]', 'rdi, r12']", "0x22d5be0 0x22d664a ['rsi, qword ptr [rax + 8]', 'rdi, r15']", "0x22d6660 0x22d7011 ['rsi, qword ptr [rax + 8]', 'rdi, r12']", "0x22d7030 0x22d7a55 ['rsi, qword ptr [r14 + 8]', 'rdi, r12']", "0x22d7a70 0x22d84c1 ['rdi, qword ptr [rax]', 'rsi, qword ptr [rax + 8]']", "0x22d84e0 0x22d8e91 ['rsi, qword ptr [rax + 8]', 'rdi, r12']", "0x22fd5f0 0x22fd6b3 ['rdi, qword ptr [rbx + 0x38]', 'rsi, qword ptr [rbx + 0x40]']", "0x22fe3b0 0x22fe459 ['rdi, qword ptr [rbx + 0x3c0]', 'rsi, qword ptr [rbx + 0x3c8]']", "0x2300870 0x2300964 ['rdi, qword ptr [rbx + 0x230]', 'rsi, qword ptr [rbx + 0x238]']", "0x23026a0 0x2302794 ['rdi, qword ptr [rbx + 0x240]', 'rsi, qword ptr [rbx + 0x248]']", "0x2303530 0x23035f7 ['rdi, qword ptr [rbx + 0x38]', 'rsi, qword ptr [rbx + 0x40]']", "0x2304740 0x2304807 ['rdi, qword ptr [rbx + 0x38]', 'rsi, qword ptr [rbx + 0x40]']", "0x23151c0 0x231528f ['rdi, qword ptr [rbx + 0x38]', 'rsi, qword ptr [rbx + 0x40]']", 'registered 1 50 46 46']

def offline_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-guarded-release.json")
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
    ident = f"node115-guarded-release-{s:x}"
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
                         label=f"Guarded release model, original type unknown ({name})",
                         source_kind="rustc 1.95.0 custom passes unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and destinations",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


def build(flags):
    with tempfile.TemporaryDirectory() as tmp:
        obj = Path(tmp) / "probe.o"
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--crate-type", "lib", "--emit=obj", "-Copt-level=3", *flags,
                        str(here / "probe.rs"), "-o", str(obj)], check=True)
        return extract(obj, "release")["release"]


s = 0x230aed0
slot = 0x64df4a0
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
check(relative[slot] == 0x635de30, "allocator")
passes = ["-Cno-prepopulate-passes", "-Cpasses=sroa,instcombine,tailcallelim"]
body, fields = build(passes + ["-Cllvm-args=-disable-block-placement"])
funcs = {"release": (body, fields)}
check(fields == [dict(offset=46, kind=9, width=4, addend=-4, symbol="_rjem_sdallocx")], fields)
check(len(body) == len(data(s)) == 50 and body[44:46] == bytes.fromhex("ff25"), "tail")
check(branches(body)[:2] == [(17, "jb", 32), (30, "jne", 33)], "guards")
controls = []
for label, flags in [("O3", []), ("placement", passes)]:
    candidate, rel = build(flags)
    diff = None
    if len(candidate) == 50:
        diff = compare(candidate, data(s), rel)["non_relocation_difference_offsets"]
        check(diff, label)
    controls.append(dict(label=label, length=len(candidate), sha256=sha(candidate),
                         different_offsets=diff, branches=branches(candidate)))
    print(label, len(candidate), diff)
check(controls[1]["length"] == 50, "placement control")

sites = []
for caller, site in [
    (0x22cffa0, 0x22d011a),
    (0x22d02d0, 0x22d0c81),
    (0x22d0ca0, 0x22d16db),
    (0x22d16f0, 0x22d20a1),
    (0x22d20c0, 0x22d2a71),
    (0x22d2a90, 0x22d3484),
    (0x22d34a0, 0x22d3e51),
    (0x22d3e70, 0x22d4821),
    (0x22d4840, 0x22d51f1),
    (0x22d5210, 0x22d5bc1),
    (0x22d5be0, 0x22d664a),
    (0x22d6660, 0x22d7011),
    (0x22d7030, 0x22d7a55),
    (0x22d7a70, 0x22d84c1),
    (0x22d84e0, 0x22d8e91),
    (0x22fd5f0, 0x22fd6b3),
    (0x22fe3b0, 0x22fe459),
    (0x2300870, 0x2300964),
    (0x23026a0, 0x2302794),
    (0x2303530, 0x23035f7),
    (0x2304740, 0x2304807),
    (0x23151c0, 0x231528f),
]:
    ops = list(decoder.disasm(data(caller), caller))
    idx, = [j for j, ins in enumerate(ops) if ins.address == site]
    call = ops[idx]
    check(call.mnemonic == "call" and call.operands[0].imm == s, site)
    prep = [ins.op_str for ins in ops[idx-4:idx] if ins.mnemonic == "mov"
            and ins.op_str.startswith(("rdi,", "rsi,"))]
    print(hex(caller), hex(site), prep)
    check({op[:3] for op in prep} == {"rdi", "rsi"}, site)
    sites.append(dict(caller=caller, site=site, inputs=prep))
register(s, "release", "guarded size", [slot], dict(sites=sites, controls=controls))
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
