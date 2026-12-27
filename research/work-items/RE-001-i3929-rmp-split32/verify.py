"""Check the 48-byte pair traversal below the finished withdrawal map."""
import csv
import os
import re
import shutil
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

EXPECTED_OFFLINE_LOG_EXACT = ['variants 2', '0x52d9e60 [488, 504]', 'registered 1 1629 1552 1541']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-rmp-split32.json")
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
    ident = f"node115-rmp-split32-{s:x}"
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
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="vendored-crates",
                         label=f"rmp-serde 1.3.0 collect_seq: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and row offset",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))



def stable(label):
    label = re.sub(r"17h[0-9a-f]{16}E", "E", label)
    label = re.sub(r"\.llvm\.[0-9]+$", "", label)
    return re.sub(r"^anon\.[0-9a-f]{32}\.", "anon.", label)


ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
loc = sec[".data.rel.ro"]["offset"] - sec[".data.rel.ro"]["address"]
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
base = here.parent / "RE-002-node115-vendored-p20-rmp-containers"
s = 0x52d9e60
expected = [0x57ceba0, 0x64df480, 0x513fb80, 0x5324d90, 0x531f7e0, 0x5324f50,
            0x64df4a0, 0x5321510, 0x5323ba0, 0x5325140, 0x64df4a0, 0x5963650,
            0x5963a10, 0x5963a10, 0x5306e90, 0x64df4a0, 0x64a46c8, 0x64df520,
            0x64df498, 0x64df4a0, 0x64df4a0, 0x63f0a50]
with tempfile.TemporaryDirectory(dir="work") as folder:
    p = Path(folder) / "h"
    shutil.copytree(base, p)
    for f, prefix in ((p / "Cargo.toml", "../"), (p / "jem/Cargo.toml", "../../")):
        f.write_text(f.read_text().replace(prefix+"RE-0", prefix+"../../research/work-items/RE-0"))
    f = p / "fam/maps_plain/lib.rs"
    f.write_text(f.read_text().replace("K<3>", "K<4, 6>").replace(" H;", " B<16>;")
                 .replace(" H<1>, K<4, 6>", " B<16>, K<4, 6>"))
    triple = "x86_64-unknown-linux-gnu"
    flags = f"-Csave-temps --remap-path-prefix={Path.cwd()}=/src"
    subprocess.run(["cargo", "+1.95.0", "rustc", "--bin", "p20_rmp_joined", "--target", triple,
                    "--manifest-path", str(p / "Cargo.toml"), "--offline", "--locked", "--release",
                    "--quiet", "--", "-Clinker=true"], check=True, env=dict(os.environ, RUSTFLAGS=flags,
                    CARGO_PROFILE_RELEASE_CODEGEN_UNITS="12", CARGO_INCREMENTAL="0",
                    CARGO_TARGET_DIR=str((p/"target").resolve())))
    models = []
    for obj in (p/"target"/triple/"release/deps").glob("p20_rmp_joined-*.rcgu.o"):
        if obj.read_bytes()[:4] != b"\x7fELF":
            continue
        for k, (body, fields) in extract(obj, "11collect_seq").items():
            if len(body) != 1629 or len(fields) != 22:
                continue
            ops = {i.address: i.op_str for i in decoder.disasm(body, 0)}
            if ops.get(485) != "rbx, [rbp + 0x20]" or ops.get(501) != ops[485]:
                continue
            if [r["offset"] for r in fields[:6]] != [160, 211, 537, 737, 762, 784]:
                continue
            models.append((stable(k), body, [dict(r, symbol=stable(r["symbol"])) for r in fields]))
    print("variants",len(models))
    check(len(models) >= 1 and all(m == models[0] for m in models), "ambiguous compiler bodies")
    name, body, fields = models[0]
funcs = {name: (body, fields)}
ops = {i.address: i for p in (0x5b684f0, 0x5324d90) for i in decoder.disasm(data(p), p)}
lea = ops[0x5b6850e]
pos = lea.address+lea.size+lea.disp+ro
check(elf[pos:pos+27] == b"finished_withdrawal_to_time", pos)
check(ops[0x5b68609].op_str == hex(s) and ops[0x5324e72].op_str == "0x5afd850", s)
check(ops[0x5b685af].op_str == "r8, [rdx + rdx*2]" and ops[0x5b685b3].op_str == "r8, 4", "stride")
for slot, dest in [(0x64df480, 0x6355830), (0x64df4a0, 0x635de30),
                   (0x64df520, 0x1681da0), (0x64df498, 0x141e264)]:
    check(relative[slot] == dest, slot)
point = 0x64a46c8
start = ro + relative[point]
length, line, col = struct.unpack_from("<QII", elf, loc+point+8)
check(elf[start:start+length].endswith(b"rmp-serde/src/encode.rs") and (line, col) == (525, 17), point)
diff = compare(body, data(0x52d1910), fields)["non_relocation_difference_offsets"]
check(diff == [488, 504], diff)
register(s, name, "48-byte rows, second field +32", expected, dict(parent=0x5b684f0, control=diff))
print(hex(s), diff)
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
