"""Compare the reader to static #115 numeric paths. Only compile/run local Rust."""
import contextlib
import hashlib
import platform
import elftools
import io
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

if not __debug__:
    raise SystemExit("assertions required")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == DIGEST
print("RE-005 #3912 node #115", DIGEST, "capstone", capstone.__version__)
print(platform.python_version(), platform.machine(), "pyelftools", elftools.__version__)
elf = ELFFile(io.BytesIO(data))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ends = {r["start"]: r["end"] for r in eh_frame_records(data)[1]}


def read(va, size):
    offset = next(elf.address_offsets(va, size))
    return data[offset:offset + size]


def body(start, size):
    assert ends[start] == start + size
    ins = list(md.disasm(read(start, size), start))
    assert ins[-1].address + ins[-1].size == ends[start]
    print(f"FDE {start:#x}..{ends[start]:#x}")
    return {i.address: i for i in ins}


def rip(i):
    assert i.reg_name(i.operands[-1].mem.base) == "rip"
    return i.address + i.size + i.disp


def entry(table, index):
    if isinstance(index, bool) or index < 0:
        raise ValueError("entry index must be non-negative: %r" % (index,))
    return table + struct.unpack("<i", read(table + index * 4, 4))[0]


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def relative(slot):
    raw = struct.pack("<QQ", slot, 8)
    section = elf.get_section_by_name(".rela.dyn").data()
    offset = section.index(raw)
    assert offset % 24 == 0
    return struct.unpack_from("<q", section, offset + 16)[0]


tags = range(0xca, 0xd4)
for start in (0x1b38990, 0x32a6050, 0x491de60):
    caller = body(start, 2264)
    table = rip(caller[start + 0x87])
    assert {entry(table, t) for t in tags} == {start + 0x98}
    call = caller[start + 0xa9]
    assert call.mnemonic == "call" and rip(call) == 0x64e4198
    print(f"table {table:#x} ca..d3 -> {start + 0x98:#x}")
    for offset in (0x1e, 0x37, 0x3b, 0x87, 0x8e, 0x95, 0x98, 0x9e, 0xa9):
        show(caller[start + offset])

helper = relative(0x64e4198)
assert helper == 0x3475c70
code = body(helper, 1043)
for addr in (0x3475c7c, 0x3475c83, 0x3475c8c, 0x3475c93, 0x3475c97, 0x3475c9a,
             0x3475f2c, 0x3475d5c, 0x3475f2f, 0x3475f33, 0x3475f3b, 0x3475f3f,
             0x3475f46, 0x3475f4a):
    show(code[addr])
table = rip(code[0x3475c8c])
eof = rip(code[0x3475f3f])
assert read(relative(eof), 27) == b"failed to fill whole buffer"
print(f"RELATIVE 0x64e4198 -> {helper:#x}, EOF {eof:#x} -> {relative(eof):#x}")


def paths(pc):
    """Follow the two successors of the payload guard up to call or return."""
    def tail(addr):
        result = []
        while len(result) < 40:
            ins = code[addr]
            result.append(ins)
            if ins.mnemonic in ("call", "ret"):
                return result
            addr = ins.operands[0].imm if ins.mnemonic == "jmp" else addr + ins.size
        raise AssertionError("unexpected CFG")

    prefix = []
    while code[pc].mnemonic not in ("jb", "jae", "je"):
        prefix.append(code[pc])
        pc += code[pc].size
    guard, branch = prefix[-1], code[pc]
    show(guard)
    show(branch)
    if branch.mnemonic == "je":
        assert guard.mnemonic == "test" and guard.op_str == "rcx, rcx"
        width = 1
    else:
        assert guard.mnemonic == "cmp"
        width = guard.operands[1].imm
    short, full = tail(branch.operands[0].imm), tail(pc + branch.size)
    if branch.mnemonic == "jae":
        short, full = full, short
    assert short[-1].mnemonic == "ret" and full[-1].mnemonic == "call"
    assert 0x3475f3b in [i.address for i in short]
    if width > 1:
        assert short[0].op_str in ("rcx, rdi", "rcx, rdx")
        assert short[0].mnemonic == "add"
        assert 0x3475f33 in [i.address for i in short]
    writes = [i for i in full if i.op_str.startswith("qword ptr [rsi +")]
    assert [i.disp for i in writes] == [16, 24]
    if width > 1:
        assert any(i.op_str == f"rcx, {width}" and i.mnemonic == "add" for i in full)
        assert any(i.mnemonic == "add" and i.operands[1].imm == -width for i in full)
    else:
        assert ("inc", "rdi") in [(i.mnemonic, i.op_str) for i in full]
        assert ("dec", "rcx") in [(i.mnemonic, i.op_str) for i in full]
    assert full[-1].operands[0].imm in ends
    for i in full:
        if i.mnemonic in ("bswap", "rol", "movq", "movd", "call", "add", "inc", "dec") or i in writes:
            show(i)
    return width, full


requests, expected = [], []
short_count = 0
raw = bytearray(read(table + 10 * 4, 40))
for tag, delta in zip(tags, struct.unpack("<10i", raw)):
    pc = table + delta
    print(f"{tag:02x} -> {pc:#x}")
    width, path = paths(pc)
    swaps = [i for i in path if i.mnemonic in ("rol", "bswap")]
    assert len(swaps) == int(width > 1)
    if swaps:
        assert swaps[0].operands[0].size == width
        if width == 2:
            assert swaps[0].op_str == "dx, 8"
    floating = any(i.op_str.startswith("xmm0,") for i in path)
    signed = tag >= 0xd0
    kind = ("F" if floating else "I" if signed else "U") + str(width * 8)
    if floating:
        kind += "Bits"
    for payload in (bytes.fromhex("8000000000000000"), bytes.fromhex("7ff1020304050607"),
                    bytes.fromhex("ffc123456789abcd"), bytes(8)):
        for n in range(width + 2):
            wire = (payload[:width] + b"\xc1")[:n]
            for peek in (0, 1):
                for err, result in enumerate(("Ok", "Err")):
                    requests.append(" ".join(map(str, (peek, err, tag, *wire))))
                    pos = 1 - peek + min(n, width)
                    if n < width:
                        short_count += 1
                        tail = f"Io {{ kind: 1, code: {eof} }} None"
                    else:
                        value = int.from_bytes(wire[:width], "big", signed=signed)
                        tail = f'CalleeOut("any", {result}) Some({kind}({value}))'
                    expected.append(f"{pos} 7 true {tail}")

rust = ["rustc", "+1.95.0", "--edition=2021"]
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
(ROOT / "work").mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
    lib = Path(tmp) / "libnode115_action_any_reader.rlib"
    probe = Path(tmp) / "probe"
    subprocess.run(rust + ["--crate-name=node115_action_any_reader", "--crate-type=rlib",
                           ROOT / "src/node115-action-any-reader/src/lib.rs", "-o", lib], check=True)
    subprocess.run(rust + [PACKET / "probe.rs", "--extern", f"node115_action_any_reader={lib}",
                           "-o", probe], check=True)
    actual = subprocess.check_output([probe], input="\n".join(requests), text=True).splitlines()
print(actual.pop(0))
assert len(actual) == len(expected)
for row, got, want in zip(requests, actual, expected):
    assert got == want, (row, got, want)
print(f"rows={len(actual)} truncated={short_count} complete={len(actual)-short_count} mismatches=0")
print("short ca:", actual[0], "full ca:", actual[16])


# Corrupt the ca/cb relative offsets in a private table copy. A four-byte
# ca payload must now take the short branch, contradicting the Rust output.
raw[:4], raw[4:8] = raw[4:8], raw[:4]
with contextlib.redirect_stdout(io.StringIO()):
    corrupt_width, _ = paths(table + struct.unpack_from("<i", raw)[0])
assert corrupt_width == 8
row = requests.index("0 0 202 128 0 0 0")
bad = f"5 7 true Io {{ kind: 1, code: {eof} }} None"
assert actual[row] != bad and "Some(F32Bits" in actual[row]
print("ca/cb swapped: 4-byte ca now short, rejected", bad)
