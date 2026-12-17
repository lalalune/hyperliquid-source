"""Static ELF checks and retained #115 traversal projection. Run at repo root."""
import csv
import hashlib
import io
import struct
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from re11_journal115 import cases_for

if not __debug__:
    raise SystemExit("run without -O")

base = 0x29710e0
raw = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(raw).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-011 #3918 node #115", digest, "capstone", capstone.__version__)
elf = ELFFile(io.BytesIO(raw))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def read(section, va, n):
    sec = elf.get_section_by_name(section)
    off = va - sec["sh_addr"]
    assert 0 <= off <= sec["sh_size"] - n
    start = sec["sh_offset"] + off
    return raw[start:start+n]


ins = {}
for fde, start, end in [(0x115d588, 0x296e2b0, 0x297013f),
                        (0x115d6c8, base, 0x29712bc),
                        (0x13c8f34, 0x5be3400, 0x5be3b49)]:
    # These three records share the pcrel/sdata4 CIE.
    size, back, disp, length = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
    assert size == 80 and fde + 4 - back == 0x103d604
    assert fde + 8 + disp == start and start + length == end
    print(f"FDE {fde:x} [{start:x},{end:x}) {length}")
    for i in md.disasm(read(".text", start, length), start):
        ins[i.address] = i
    assert i.address + i.size == end

rela = elf.get_section_by_name(".rela.dyn").data()
assert (0x64e6d68, 8, 0x5be3400) in struct.iter_unpack("<QQq", rela)
print("RELATIVE 64e6d68 -> 5be3400")
table = 0x942248
for tag, arm in [(6, 0x5be36f1), (8, 0x5be3915), (9, 0x5be3536)]:
    assert table + struct.unpack("<i", read(".rodata", table + 4*tag, 4))[0] == arm
    print(f"table {table:x} tag={tag} -> {arm:x}")


def check_stop(data):
    pair = [(i.mnemonic, i.op_str) for i in md.disasm(data, 0x29711a5)]
    if pair != [("cmp", "al, 0xc"), ("je", "0x2971203")]:
        raise ValueError(pair)


gate = read(".text", 0x29711a5, 4)
check_stop(gate)
bad = bytearray(gate)
bad[2] ^= 1
try:
    check_stop(bad)
except ValueError as e:
    print("rejected corrupt branch", bad.hex(), e)
else:
    raise AssertionError("accepted inverted stop")

for pc in (0x296eb7e, 0x296f08f):
    assert (ins[pc].mnemonic, ins[pc].op_str) == ("call", hex(base))
for pc in (0x296eb7e, 0x296f08f, 0x2971102, 0x2971109, 0x297110d, 0x2971115,
           0x297111c, 0x297111f, 0x2971122, 0x2971221, 0x2971257, 0x297125e,
           0x2971128, 0x297112c, 0x2971130, 0x2971132, 0x2971136, 0x297113a,
           0x297113e, 0x2971141, 0x2971159, 0x2971161, 0x2971195, 0x29711a0,
           0x29711a5, 0x29711a7, 0x29711ab, 0x29711b0, 0x29711f7, 0x29711f9,
           0x2971201, 0x2971214, 0x5be3417, 0x5be3425, 0x5be371a, 0x5be371e,
           0x5be3722, 0x5be3577, 0x5be357f, 0x5be3963, 0x5be3972, 0x5be3977):
    i = ins[pc]
    print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
i = ins[0x2971195]
assert i.address + i.size + struct.unpack("<i", i.bytes[-4:])[0] == 0x64e6d68


def fields(s):
    return {k: int(v, 0) for k, v in (pair.split("=") for pair in s.split(",") if pair != "-")}


prior = Path("research/work-items/RE-011-journal-revert-write-115/cases-revert.tsv")
assert hashlib.sha256(prior.read_bytes()).hexdigest() == "9906fcb02cf3c25a1676ade1c320fe2f1510c412947a5f18e1477748bc53a04c"
rows = csv.DictReader(prior.read_text().splitlines(), delimiter="\t")
inputs = cases_for("rev", base, 3600)[::2]
out = []
stops = calls = drops = 0
for r, c in zip((r for r in rows if int(r["copy"], 0) == base), inputs, strict=True):
    assert r["match"] == "yes" and int(r["case"]) == c["idx"]
    assert tuple(map(int, r["checkpoint"].split("/"))) == c["ck"][:2]
    assert [int(x, 0) for x in r["watermark"].split("vs")] == [c["ck"][2], c["water"]]
    for col, key in zip(("logs", "journal", "depth", "spec"), ("nlogs", "jlen", "depth", "spec")):
        assert int(r[col], 0) == c[key]
    stop = next((j for j, entry in enumerate(c["journal"]) if entry[0] == 12), c["jlen"])
    final, events = fields(r["final"]), fields(r["events"])
    water = c["ck"][2] if r["outcome"].endswith("water-lowered") else c["water"]
    stops += "stopped-at-sentinel" in r["outcome"]
    calls += events.get("apply", 0)
    drops += events.get("drop", 0)
    assert final["logs"] + events.get("drop", 0) == c["nlogs"]
    values = (c["nlogs"], c["jlen"], c["depth"], c["water"], c["spec"], stop,
              *c["ck"], final["logs"], final["jlen"], final["depth"], water, events.get("apply", 0))
    out.append(" ".join(map(str, values)) + "\n")
fixture = Path("src/node115-sstore-journaled/tests/checkpoint.txt")
data = "".join(out).encode()
if sys.argv[1:] == ["--write"]:
    fixture.write_bytes(data)
assert fixture.read_bytes() == data
print(f"rows={len(out)} stop_hits={stops} calls={calls} drops={drops} sha256={hashlib.sha256(data).hexdigest()}")
