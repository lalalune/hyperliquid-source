"""Verify both URL serializer cleanup paths against the published crate object."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['0x2abc040 0x2aeaa3b 0x200 93 93', '0x2c9fc60 0x2cb611b 0x2a0 93 93']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')



here = Path(__file__).resolve().parent.relative_to(Path.cwd())
evidence = here / "records.json"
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
slot = 0x64df4a0
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
check(relative[slot] == 0x635de30, "allocator")

baseline = json.loads(Path("research/byte-windows/evm-rpc-url-query.json").read_bytes())["windows"][0]
source = baseline["source"]
obj = Path(source["path"]).read_bytes()[source["offset"]:][:source["length"]]
check(sha(obj) == source["body_sha256"] == "614716723833115ac88229013104d2bfd99985ae5e701a3e124bca95005bf11e", "crate object")
original = json.loads(Path(baseline["evidence"]).read_bytes())["records"][0]
rel = original["relocations"]
check([(r["offset"], r["kind"], r["addend"]) for r in rel] == [(70, 4, -4), (97, 9, -4)], rel)
check("restore_already_parsed_fragment" in rel[0]["symbol"] and rel[1]["symbol"] == "_rjem_sdallocx", rel)
check("UrlQuery" in original["symbols"][0], "type")


def matches(body, start):
    return (compare(obj, body, rel)["relocation_qualified"]
            and slots(body, start, rel) == [0x5d02200, slot])


records = []
windows = load_registry(".")["windows"]
for start, parent, pc, arg in [(0x2abc040, 0x2ae7fd0, 0x2aeaa3b, 0x200),
                                (0x2c9fc60, 0x2cb37d0, 0x2cb611b, 0x2a0)]:
    body = data(start)
    check(matches(body, start), start)
    ops = list(decoder.disasm(data(parent), parent))
    j = next(k for k, op in enumerate(ops) if op.address == pc)
    check(ops[j].mnemonic == "call" and ops[j].op_str == hex(start), pc)
    check(ops[j-1].mnemonic == "lea" and ops[j-1].op_str == f"rdi, [rsp + {arg:#x}]", arg)
    for offset in (70, 97, 0):
        mutant = bytearray(body)
        mutant[offset] ^= 1
        check(not matches(bytes(mutant), start), offset)
    ident = f"node115-xcopy-{start:x}"
    registered, = [w for w in windows if w["target"] == "node115" and
                   w["start"] < ends[start] and w["end"] > start]
    check(registered["id"] == ident and registered["start"] == start and
          registered["end"] == ends[start] and registered["target_body_sha256"] == sha(body), ident)
    decoded = {i.address: i for i in decoder.disasm(body, 0)}
    branches = [(pos, i.mnemonic, i.operands[0].imm) for pos, i in decoded.items()
                if i.mnemonic in ("je", "jne")]
    check(branches == [(0x14, "jne", 0x17), (0x26, "je", 0x4f),
                       (0x52, "je", 0x16), (0x57, "je", 0x16)], branches)
    for pos, instruction in [(0x16, "ret"), (0x17, "mov rax, qword ptr [rdi + 0x18]"),
                             (0x1b, "mov qword ptr [rdi + 0x18], 0"),
                             (0x3c, "mov qword ptr [rdi], rcx"), (0x3f, "mov rsi, rsp"),
                             (0x42, "mov rdi, rax"), (0x4e, "ret"),
                             (0x59, "mov rdi, qword ptr [rdi + 8]")]:
        i = decoded[pos]
        check(f"{i.mnemonic} {i.op_str}".strip() == instruction, pos)
    stats = compare(obj, body, rel)
    records.append(dict(start=start, end=ends[start], registered=ident, branches=branches, parent=parent, call=pc, stack_offset=arg,
                        source_offset=source["offset"], source_body_sha256=sha(obj),
                        target_body_sha256=sha(body), relocations=rel, resolved=[0x5d02200, slot, relative[slot]], comparison=stats))
    print(hex(start), hex(pc), hex(arg), stats["raw_equal_bytes"], stats["equal_non_relocation_bytes"])
payload = encode(dict(records=records))
if emit:
    evidence.write_bytes(payload)
else:
    check(evidence.read_bytes() == payload, evidence)
