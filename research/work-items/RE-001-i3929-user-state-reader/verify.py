"""Check the four-field reader and reject altered displacements."""
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone


sys.path.insert(0, "tools")
from byte_progress import compare, load_registry
from elf_index import sections
from packet_files import unchanged

EXPECTED_OFFLINE_LOG_EXACT = ['0x47d4cd0 UserState onvl 19 operands 647 mutations']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')



here = Path(__file__).resolve().parent.relative_to(Path.cwd())
shard = Path("research/byte-windows/foundation-user-state-reader.json")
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


s = 0x47d4cd0
doc = json.loads(evidence.read_bytes())
row, = doc["records"]
body = archive.read_bytes()
dst = data(s)
rel = row["relocations"]
check(doc["sha256"] == sha(elf) and row["start"] == s and row["end"] == ends[s]
      and row["source_hex"] == body.hex() and row["target_hex"] == dst.hex()
      and row["source_body_sha256"] == sha(body) and row["target_body_sha256"] == sha(dst), "body")
check(len(rel) == 19 and len(body) == 647 and compare(body, dst, rel)["relocation_qualified"], "extent")
expected = [int(row["sites"][str(x["offset"])]["address"], 16) for x in rel]
check(slots(dst, s, rel) == expected, "sites")
for i in range(647):
    altered = bytearray(dst)
    altered[i] ^= 1
    masked = any(x["offset"] <= i < x["offset"] + 4 for x in rel)
    check(compare(body, altered, rel)["relocation_qualified"] == masked, i)
    check(not masked or slots(altered, s, rel) != expected, i)

parent = 0x4973dc0
ins = {i.address: i for i in decoder.disasm(data(parent), parent)}
call = ins[parent + 3359]
check(call.mnemonic == "call" and call.op_str == hex(s), "reader")
ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
for pc, offset in zip(range(0x4975210, 0x4975234, 9), (2, 0, 1, 3)):
    op = ins[pc]
    check(op.mnemonic == "lea" and op.address + op.size + op.disp == 0x90e59e + offset, pc)
check(elf[ro+0x90e59e:ro+0x90e5a2] == b"onvl", "keys")
print("0x47d4cd0 UserState onvl 19 operands 647 mutations")

ident = "node115-user-state-reader-47d4cd0"
check(not any(w["target"] == "node115" and s < w["end"] and w["start"] < ends[s]
              and w["id"] != ident for w in load_registry(".")["windows"]), "overlap")
selected = [dict(id=ident, target="node115", component="foundation", dependency="vendored-crates",
                 label="rmp-serde copied byte sequence visitor for four-field UserState",
                 source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                 start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                 boundary_basis="Complete FDE, STT_FUNC, unwind and caller",
                 source=dict(path=str(archive), encoding="binary", offset=0,
                             length=len(body), body_sha256=sha(body)),
                 relocations=dict(path=str(evidence), pointer=["records", 0, "relocations"]))]
files = {archive: body, evidence: evidence.read_bytes(),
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
