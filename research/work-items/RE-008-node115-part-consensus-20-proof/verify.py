"""Offline #115 MakeQuorumState time visitor comparison. Run from repo root."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs

if not __debug__:
    raise RuntimeError("enable assertions")
here = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
assert sha(data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-008 #115", sha(data), "capstone", cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
index = {}
for line in Path("work/index/node-115-fde.tsv").open():
    if line.startswith("0x"):
        a, b, _, _, fde, *_ = line.split()
        index[int(a, 16)] = int(b, 16), int(fde, 16)


def body(start):
    end, fde = index[start]
    # #115 .eh_frame pcrel sdata4 initial_location and range.
    assert 0xca6ed8 <= fde < 0x1418254
    delta, size = struct.unpack_from("<iI", data, fde + 8)
    assert (fde + 8 + delta, size) == (start, end - start)
    code = data[start - 4096:end - 4096]
    ins = {i.address: i for i in md.disasm(code, start)}
    assert sum(i.size for i in ins.values()) == size
    print(f"FDE {fde:x} [{start:x},{end:x})")
    return ins


def check(ins, addr, mnemonic):
    i = ins[addr]
    assert i.mnemonic == mnemonic
    print(f"{addr:x} {i.mnemonic} {i.op_str}")
    return i


def call(ins, addr):
    return check(ins, addr, "call").operands[0].imm


def lea(ins, addr):
    i = check(ins, addr, "lea")
    assert i.operands[1].mem.base == cs.x86.X86_REG_RIP
    return addr + i.size + i.operands[1].mem.disp


reader = body(0x1f29bc0)
assert check(reader, 0x1f29e17, "cmp").operands[1].imm == 1
assert check(reader, 0x1f29e1f, "cmp").operands[1].imm == ord("t")
assert check(reader, 0x1f29e27, "jne").operands[0].imm == 0x1f2a093
assert lea(reader, 0x1f2a06c) == 0x6426090
rel = subprocess.check_output(["readelf", "-rW", node], text=True)
assert any(row.split()[-2:] == ["R_X86_64_RELATIVE", "2773810"]
           for row in rel.splitlines() if row.startswith("00000000064260a8 "))
fmt = body(0x2773810)
literal = lea(fmt, 0x277381b)
length = check(fmt, 0x2773822, "mov").operands[1].imm
assert data[literal:literal+length] == b"struct MakeQuorumState"
print("6426090 + 24 -> 2773810 ->", data[literal:literal+length])
assert call(reader, 0x1f29d6a) == call(reader, 0x1f29f1d) == 0x1e3e040
string = body(0x1e3e040)
assert check(string, 0x1e3e0c8, "cmp").operands[1].imm == 34
start = call(string, 0x1e3e113)
assert start == 0x26f99a0

# Resolve the error symbol from the distinct date-only visitor, before
# examining the datetime visitor. Bind each normal table case to Chrono.
dest = call(body(0x2ce1af0), 0x2ce1c31)
err = body(dest)
table = lea(err, dest + 40)
assert check(err, dest + 54, "jmp").op_str == "rax"
messages = ("input is out of range", "no possible date and time matching input",
            "input is not enough for unique date and time", "input contains invalid characters",
            "premature end of input", "trailing input", "bad or unsupported format string")
for n, expected in enumerate(messages):
    addr = table + struct.unpack_from("<i", data, table + 4*n)[0]
    size = check(err, addr, "mov").operands[1].imm
    msg = lea(err, addr + 5)
    assert data[msg:msg+size] == expected.encode()
    print(n, expected)

wave = here.parent / "RE-002-node115-rust-vendor-wave7-census"
peer = here.parent / "RE-002-i3929-zforks-vendor-peer-relocations"
r = next(x for x in json.loads((peer/"comparison.json").read_text())["records"]
         if x["start"] == start)
w = next(x for x in json.loads((wave/"census.json").read_text())["records"] if x["start"] == start)
assert w["start"] == start and "NaiveDateTimeVisitor" in w["symbol"]
pos = w["source_offset"]
obj = (wave/"bodies.bin").read_bytes()[pos:pos+350]
assert sha(obj) == w["source_body_sha256"] == r["unlinked_sha256"]
assert [x["offset"] for x in w["relocations"]] == [200, 207, 220, 262, 335]


peer_base = r["peer"]
body(peer_base)
symbols = []
for field in w["relocations"]:
    pc = peer_base + field["offset"]
    value, = struct.unpack_from("<i", data, pc - 4096)
    symbols.append(pc + value - field["addend"])
print("peer symbols", *map(hex, symbols))
assert symbols == r["destinations"]


def place(symbol):
    out = bytearray(obj)
    for field, address in zip(w["relocations"], symbols[:4] + [symbol], strict=True):
        off = field["offset"]
        assert field["width"] == 4 and field["kind"] in (2, 4, 9)
        struct.pack_into("<i", out, off, address + field["addend"] - (start + off))
    return bytes(out)


linked = place(dest)
ins = body(start)
assert index[start][0] == start + len(linked)
assert check(ins, 0x26f9a96, "jne").operands[0].imm == 0x26f9ace
assert check(ins, 0x26f9ada, "lea").op_str == "ecx, [rsi + rsi*2 + 5]"
assert call(ins, 0x26f9aee) == dest
native = data[start-4096:start-4096+350]
assert sha(native) == w["target_body_sha256"]
pos = r["source_offset"]
prior = (peer/"placed.bin").read_bytes()[pos:pos+350]
assert sha(prior) == r["source_body_sha256"]
assert prior[:335] == linked[:335] and prior[339:] == linked[339:]
for name, sample in [("unlinked", obj), ("prior", prior), ("peer trial", place(r["destinations"][4])),
                     ("shifted", place(dest+1)), ("linked", linked)]:
    diffs = [n for n, pair in enumerate(zip(sample, native, strict=True)) if pair[0] != pair[1]]
    print(name, 350-len(diffs), "/350", diffs)
    assert (not diffs) == (name == "linked")
bad = bytearray(native)
bad[0x26f9a96-start] ^= 1
assert next(md.disasm(bad[246:], 0x26f9a96)).mnemonic == "je"
assert linked != bad
print("corrupt jne -> je rejected, masks=0", sha(linked))
if sys.argv[1:] == ["--write"]:
    (here/"linked.bin").write_bytes(linked)
assert (here/"linked.bin").read_bytes() == linked
