"""Check the outcome result and reject altered displacements."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x1898120 four calls 192-byte buckets 248 mutations']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')



here = Path(__file__).resolve().parent.relative_to(Path.cwd())
shard = Path("research/byte-windows/foundation-settled-result.json")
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


s = 0x1898120
doc = json.loads(evidence.read_bytes())
row, = doc["records"]
body = archive.read_bytes()
dst = data(s)
rel = row["relocations"]
check(doc["sha256"] == sha(elf) and row["start"] == s and row["end"] == ends[s]
      and row["source_hex"] == body.hex() and row["target_hex"] == dst.hex()
      and row["source_body_sha256"] == sha(body) and row["target_body_sha256"] == sha(dst), "body")
check(len(rel) == 10 and len(body) == 248 and compare(body, dst, rel)["relocation_qualified"], "extent")
expected = [0x4af9b8, 0x189e140, 0x64df4a0, 0x23248a0, 0x64df4a0,
            0x64459b0, 0x6445938, 0x64df520, 0x1893e40, 0x63f0a50]
check(slots(dst, s, rel) == expected, "sites")
for i in range(248):
    altered = bytearray(dst)
    altered[i] ^= 1
    masked = any(x["offset"] <= i < x["offset"] + 4 for x in rel)
    check(compare(body, altered, rel)["relocation_qualified"] == masked, i)
    check(not masked or slots(altered, s, rel) != expected, i)

parent = 0x18e6ae0
decoded = list(decoder.disasm(data(parent), parent))
sites = [(op.address - parent, decoded[i-1].mnemonic, decoded[i-1].op_str)
         for i, op in enumerate(decoded) if op.mnemonic == "call" and op.op_str == hex(s)]
check(sites == [(pc, "lea", f"rdi, [rsp + {hex(stack)}]")
                for pc, stack in [(1940,152), (2366,80), (2384,152), (2414,80)]], sites)
check([x["offset"] for x in doc["parent_fields"]] == [pc+1 for pc, _, _ in sites], "caller")
ro = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
table = expected[0]
cases = [table + x - s for x in struct.unpack_from("<7i", elf, ro + table)]
check(cases == [59,59,197,197,197,169,169] == [r[2] for r in row["jump_table"]], cases)
ops = {i.address: (i.mnemonic, i.op_str) for a in (s, 0x1893e40)
       for i in decoder.disasm(data(a), a)}
check(ops[s+59] == ("mov", "rdi, qword ptr [rbx + 0x10]"), "error by value")
check(ops[s+159] == ("shl", "r14, 6") and ops[s+163] == ("lea", "rsi, [r14 + r14*2]"), "stride")
check(ops[0x1893e44] == ("call", "0x23248a0") and ops[0x1893e55] == ("shl", "rax, 6")
      and ops[0x1893e59] == ("lea", "rsi, [rax + rax*2]"), "unwind")
check(doc["negative"] == [[162,166]], "OutcomeSpec")
loc = sec[".data.rel.ro"]["offset"] - sec[".data.rel.ro"]["address"]
for address, line, column in [(0x64459b0, 2489, 9), (0x6445938, 169, 43)]:
    check(struct.unpack_from("<QQII", elf, loc + address) == (0,69,line,column), address)
print("0x1898120 four calls 192-byte buckets 248 mutations")

ident = "node115-settled-result-1898120"
check(not any(w["target"] == "node115" and s < w["end"] and w["start"] < ends[s]
              and w["id"] != ident for w in load_registry(".")["windows"]), "overlap")
selected = [dict(id=ident, target="node115", component="foundation", dependency="rust-core",
                 label="Result cleanup of SettledOutcomeSpec map with 192-byte buckets",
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
