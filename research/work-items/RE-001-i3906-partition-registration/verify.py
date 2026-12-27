"""Register three existing inclusive results after a cross-layout rebuild."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x4dce3e3 0x57f2c40 stride 24 inclusive 228 strict 226', '0x4dce7fa 0x57f2b50 stride 32 inclusive 234 strict 250', '0x4dce4ca 0x57f35c0 stride 64 inclusive 234 strict 250', 'registered 3 696 696 696']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-partition-registration.json")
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
    ident = f"node115-partition-registration-{s:x}"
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
                         label=f"VecDeque inclusive partition, {context['stride']}-byte rows",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and internal branches",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


def build(source):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "probe.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--crate-type", "staticlib", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=4", "-Csave-temps", "probe.rs"], check=True, cwd=tmp)
        funcs = {}

        for obj in path.glob("probe.probe.*.rcgu.o"):
            funcs.update(extract(obj,"partition_point"))
        return {key: pair for key, pair in funcs.items() if pair[0] and "vec_deque" in key}


targets = [(0x57f2c40, 0x4dce320, 0x4dce3e3, 2, 226),
           (0x57f2b50, 0x4dce7b0, 0x4dce7fa, 3, 250),
           (0x57f35c0, 0x4dce480, 0x4dce4ca, 7, 250)]
source = (here / "probe.rs").read_text()
for s, parent, pc, count, strict_len in targets:
    probe = source.replace("[u64; 2]", f"[u64; {count}]")
    funcs = build(probe)
    (key, (body, fields)), = funcs.items()
    (_, (strict, control_fields)), = build(probe.replace("<=", "<")).items()
    check(not fields and not control_fields and len(strict) == strict_len, key)
    if count == 2:
        check(strict == data(0x57f2fb0), "strict sibling")
    for other, _, _, _, _ in targets:
        check((body == data(other)) == (other == s) and strict != data(other), hex(other))
    ops = {i.address: i for i in decoder.disasm(data(parent), parent)}
    check(ops[pc].mnemonic == "call" and ops[pc].op_str == hex(s), hex(pc))
    if count == 2:
        check(ops[0x4dce3b5].mnemonic == "je" and ops[0x4dce3b5].op_str == hex(pc)
              and ops[0x4dce3b7].op_str == "0x57f2fb0", "endpoint flag")
    else:
        check(ops[pc+5].op_str == "rdx, qword ptr [r14 + 0x18]"
              and ops[pc+9].op_str == "rax, rdx" and ops[pc+12].mnemonic == "ja", "length")
    insns = list(decoder.disasm(body, 0))
    landings = {i.address for i in insns}
    check(sum(i.size for i in insns) == len(body), key)
    check(all(i.mnemonic != "call" and "rip" not in i.op_str
              and (not i.mnemonic.startswith("j") or i.operands[0].imm in landings)
              for i in insns), key)
    width = (count + 1)*8
    print(hex(pc), hex(s), "stride", width, "inclusive", len(body), "strict", len(strict))
    register(s, key, f"unsigned inclusive stride {width}", [], dict(parent=parent, call=pc, stride=width))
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
