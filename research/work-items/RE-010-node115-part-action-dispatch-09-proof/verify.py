"""Run from the repository root. Only the local Rust probe is executed."""
import hashlib
import io
from pathlib import Path
import struct
import subprocess

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("checks require assertions")

packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = target.read_bytes()
assert hashlib.sha256(data).hexdigest() == digest
print("RE-010 #3924 Linux x86-64 #115", digest, "capstone", capstone.__version__)
elf = ELFFile(io.BytesIO(data))
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True


def read(va, size):
    offset, = elf.address_offsets(va, size)
    return data[offset:offset + size]


def decode(start, body):
    rows = {i.address: i for i in cs.disasm(body, start)}
    assert sum(i.size for i in rows.values()) == len(body)
    for i in rows.values():
        if i.group(capstone.CS_GRP_JUMP):
            assert i.operands[0].imm in rows
    return rows


def function(fde, start, length):
    # Both use the same zR CIE with pcrel sdata4 (0x1b).
    back, relative, size = struct.unpack("<Iii", read(fde + 4, 12))
    cie = fde + 4 - back
    assert cie == 0xca6ed8
    assert read(cie + 4, 13) == bytes.fromhex("00000000 017a5200 017810011b")
    assert (fde + 8 + relative, size) == (start, length)
    body = read(start, length)
    print(f"FDE {fde:#x} [{start:#x},{start+size:#x})", hashlib.sha256(body).hexdigest())
    return decode(start, body)


core = function(0xd85c78, 0x2c2cb40, 1034)
helper = function(0xcb7c70, 0x1567a50, 120)
rows = core | helper


def check(addr, expected, source=rows):
    i = source[addr]
    assert f"{i.mnemonic} {i.op_str}" == expected, hex(addr)
    print(f"{addr:x} {i.bytes.hex()} {expected}")


def rip(addr):
    i = rows[addr]
    assert i.operands[-1].mem.base == capstone.x86.X86_REG_RIP
    dest = addr + i.size + i.disp
    print(f"{addr:x} {i.bytes.hex()} {i.mnemonic} {i.op_str} -> {dest:#x}")
    return dest


check(0x2c2cb51, "mov r12, r8")
check(0x2c2cb79, "call 0x2a8ae60")
check(0x2c2cb7e, "cmp rax, 0x5f5e100")
check(0x2c2cb84, "jae 0x2c2cba5")
check(0x2c2cb96, "mov word ptr [rbx], 0x11d")
check(0x2c2cba5, "test r13b, 1")
check(0x2c2cba9, "je 0x2c2cd2a")
check(0x2c2cbda, "mov qword ptr [rsp + 0x20], r12")
check(0x2c2cbdf, "movabs rax, 0x292f57ce8accbff")
bound = rows[0x2c2cbdf].operands[1].imm
check(0x2c2cbe9, "cmp r12, rax")
check(0x2c2cbec, "ja 0x2c2cf17")
date_slot = rip(0x2c2cc13)
check(0x2c2cc1d, "test eax, eax")
check(0x2c2cc1f, "je 0x2c2cf17")
check(0x2c2cf17, "lea rdi, [rsp + 0x40]")
arg = "lea rsi, [rsp + 0x20]"
check(0x2c2cf1c, arg)
check(0x2c2cf21, "call 0x1567a50")
check(0x2c2cf26, "cmp byte ptr [rsp + 0x40], 0")
check(0x2c2cf2b, "je 0x2c2cf3d")
check(0x2c2cf2d, "mov rax, qword ptr [rsp + 0x48]")
check(0x2c2cf32, "mov word ptr [rbx], 0x89")
check(0x2c2cf37, "mov qword ptr [rbx + 8], rax")
check(0x2c2cf3b, "jmp 0x2c2cf02")
check(0x1567a5a, "mov qword ptr [rsp + 0x10], rsi")
display_slot = rip(0x1567a5f)
template = rip(0x1567a6b)
assert rip(0x1567a88) == 0x14ce760
assert read(rip(0x1567a94), 2) == b"\xc0\0"
format_slot = rip(0x1567aa8)
check(0x1567ab1, "call 0x14cbdd0")
check(0x1567ab6, "mov qword ptr [rbx + 8], rax")
check(0x1567aba, "mov dword ptr [rbx], 1")
bindings = {date_slot: 0x1628f50, display_slot: 0x1689420, format_slot: 0x141e3a0}
rela = elf.get_section_by_name(".rela.dyn")
for slot, kind, dest in struct.iter_unpack("<QQq", rela.data()):
    if slot in bindings:
        assert kind == 8 and bindings.pop(slot) == dest
        print(f"RELATIVE {slot:#x} -> {dest:#x}")
assert not bindings
length = read(template, 1)[0]
assert length == 37 and read(template + 1 + length, 2) == b"\xc0\0"
prefix = read(template + 1, length).decode("ascii")
print("template", read(template, length + 3).hex())

# Change only the LEA displacement after authentication, keeping a valid CFG.
bad = bytearray(read(0x2c2cb40, 1034))
bad[0x2c2cf20 - 0x2c2cb40] = 0x28
mutant = decode(0x2c2cb40, bytes(bad))
try:
    check(0x2c2cf1c, arg, mutant)
except AssertionError:
    print("rejected corrupt argument", mutant[0x2c2cf1c].op_str)
else:
    raise RuntimeError("accepted wrong timestamp slot")

out = Path("work/ad09")
subprocess.run(["cargo", "+1.95.0", "build", "-j2", "--offline", "--locked",
                "--manifest-path", "src/node115-schedule-cancel/Cargo.toml",
                "--target-dir", out], check=True)
probe = out / "probe"
subprocess.run(["rustc", "+1.95.0", "--edition=2024", packet / "probe.rs",
                "-L", f"dependency={out}/debug/deps", "--extern",
                f"node115_schedule_cancel={out}/debug/libnode115_schedule_cancel.rlib",
                "-o", probe], check=True)
# Gregorian days before 262143 minus days before 1970.
def before(year):
    y = year - 1
    return 365*y + y//4 - y//100 + y//400


first_bad = (before(262143) - before(1970)) * 86400000
cases = [first_bad - 1, first_bad, bound, bound + 1, 1 << 63, (1 << 64) - 1]
actual = subprocess.check_output([probe, *map(str, cases)], text=True)
print(actual, end="")
expected = []
for ms in cases:
    expected.append(f"{ms} 99999999 0x11d -")
    # Existing count 10 makes a valid far-future deadline fail the later guard.
    response = "0x11c -" if ms < first_bad else f"0x89 {prefix}{ms}"
    expected.append(f"{ms} 100000000 {response}")
assert actual.splitlines() == expected
print("PASS 12 Rust requests, unchanged tracker, 1 corrupt operand rejected")
