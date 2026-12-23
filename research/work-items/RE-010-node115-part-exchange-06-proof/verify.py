"""Run from repo root. Decode ELF data only. Execute independently built Rust."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-010 #3919 node115", digest, "capstone", cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
premium = 0x44d9060
slot = 0x64e5f70
bodies = {}
with target.open("rb") as stream:
    elf = ELFFile(stream)
    text = elf.get_section_by_name(".text")
    frame = elf.get_section_by_name(".eh_frame")

    def read(section, addr, size):
        off = addr - section["sh_addr"]
        assert 0 <= off <= section["sh_size"] - size
        stream.seek(section["sh_offset"] + off)
        return stream.read(size)

    for fde, start, size in [
        (0xec2560, premium, 1188), (0xef3950, 0x46a6370, 1260),
        (0x111a3e4, 0x24e5d00, 647), (0x13bb014, 0x5b34d90, 1446),
        (0x13bb35c, 0x5b39440, 1446),
    ]:
        length, back, delta, span = struct.unpack("<IIiI", read(frame, fde, 16))
        assert length >= 12 and fde + 4 - back in (0xca6ed8, 0x103d604)
        assert fde + 8 + delta == start and span == size
        bodies[start] = read(text, start, size)
        print(f"FDE {fde:#x} [{start:#x},{start+size:#x})")
    reloc = elf.get_section_by_name(".rela.dyn")
    assert reloc["sh_entsize"] == 24
    assert (slot, 8, premium) in struct.iter_unpack("<QQq", reloc.data())
    print(f"RELATIVE {slot:#x} -> {premium:#x}")


def decode(start, data):
    rows = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in rows.values()) == len(data)
    for ins in rows.values():
        if ins.group(cs.CS_GRP_JUMP) and ins.operands[0].type == cs.CS_OP_IMM:
            assert ins.operands[0].imm in rows
    return rows


def line(i):
    return f"{i.mnemonic} {i.op_str}".strip()


def block(rows, addr, instructions):
    for expected in instructions.split("|"):
        i = rows[addr]
        assert line(i) == expected, (hex(addr), line(i), expected)
        addr += i.size
    return addr


for start, call, buf, saved, dest, clear in [
    (0x24e5d00, 0x24e5e57, 0x10, "r13", "8", "ebp"),
    (0x5b34d90, 0x5b34f8c, 0x30, "rbp", "0x18", "r14d"),
    (0x5b39440, 0x5b3963c, 0x30, "rbp", "0x18", "r14d"),
]:
    rows = decode(start, bodies[start])
    ins = rows[call]
    assert ins.bytes[:2] == b"\xff\x15" and call + 6 + ins.operands[0].mem.disp == slot
    setup = [line(i) for a, i in rows.items() if call - 27 <= a < call]
    assert f"lea rdi, [rsp + {buf:#x}]" in setup and f"mov rcx, {saved}" in setup
    branch = block(rows, call + 6, f"xor {clear}, {clear}|cmp qword ptr [rsp + {buf+8:#x}], 0|sete byte ptr [rsp + 7]")
    assert rows[branch].mnemonic == "je"
    miss = rows[branch].operands[0].imm
    join = block(rows, miss, f"mov qword ptr [rsp + {dest}], {saved}")
    block(rows, branch + rows[branch].size,
          f"movsd xmm0, qword ptr [rsp + {buf:#x}]|movsd qword ptr [rsp + {dest}], xmm0|jmp {join:#x}")
    print(f"{call:x}", " | ".join(line(i) for a, i in rows.items() if call <= a < join))


def stores(data):
    rows = decode(premium, data)
    block(rows, 0x44d9107, "xorpd xmm0, xmm0|ucomisd xmm1, xmm0|jne 0x44d912e|jp 0x44d912e|mov eax, dword ptr [rip + 0x20170bf]")
    block(rows, 0x44d911f, "test eax, eax|jne 0x44d9499|xor ecx, ecx|jmp 0x44d946c")
    block(rows, 0x44d94da, "mov rdi, rbx|xor ecx, ecx|jmp 0x44d946c")
    block(rows, 0x44d9135, "mov qword ptr [rsp + 0x18], rdi")
    block(rows, 0x44d91ec, "call 0x46a6370|mov r15, rax|lea rdx, [r13 + 0xc8]|mov rdi, r13|mov rsi, r12|call 0x46a6370|xor ecx, ecx")
    block(rows, 0x44d920e, "test r15, r15|je 0x44d92ed|test rax, rax|mov rdi, qword ptr [rsp + 0x18]|je 0x44d946c")
    block(rows, 0x44d92ed, "mov rdi, qword ptr [rsp + 0x18]|jmp 0x44d946c")
    block(rows, 0x44d945b, "movsd qword ptr [rdi], xmm0|mov qword ptr [rdi + 8], r15")
    block(rows, 0x44d9469, "mov rcx, rax|mov qword ptr [rdi + r12], rcx|mov rax, rdi")
    offsets = []
    for addr in (0x44d9119, 0x44d9208, 0x44d9463):
        i = rows[addr]
        assert line(i).startswith("mov r12d, ") and i.operands[1].imm in (0, 8, 16)
        offsets.append(i.operands[1].imm // 8)
    return rows, offsets


def expected(offsets):
    oracle_miss, impact_miss, success = offsets
    words = [0x7ff8000000000042, 2**64 - 1, 99]
    for name, oracle, a, b in [
        ("oracle", 0, 10, 14), ("present", 16, 10, 14), ("first", 16, 0, 14),
        ("flat", 12, 10, 14), ("second", 16, 10, 0),
    ]:
        if not oracle or not a or not b:
            words[impact_miss if oracle else oracle_miss] = 0
        else:
            words[0] = struct.unpack("<Q", struct.pack("<d", (a+b)/(2*oracle)-1))[0]
            words[1] = a
            words[success] = b
        yield (name, *words)


rows, offsets = stores(bodies[premium])
for a, i in rows.items():
    if (0x44d9119 <= a <= 0x44d9129 or 0x44d91ec <= a <= 0x44d921f
            or 0x44d92ed <= a <= 0x44d92f2 or 0x44d945b <= a <= 0x44d9470):
        print(f"{a:x} {i.bytes.hex()} {line(i)}")
cmd = "cargo +1.95.0 test -j2 --offline --locked --release --manifest-path src/node115-funding-premium/Cargo.toml --test output -- --nocapture"
print(cmd)
log = subprocess.check_output(cmd.split(), text=True, env=dict(os.environ, CARGO_TARGET_DIR="work/p06/target"))
actual = []
for row in log.splitlines():
    if row.startswith("record "):
        print(row)
        _, name, *values = row.split()
        actual.append((name, *map(int, values)))
assert len(actual) == 5 and actual == list(expected(offsets))
for addr, value, failures in [(0x44d9119, 16, ["oracle"]), (0x44d9208, 16, ["first", "second"])]:
    corrupt = bytearray(bodies[premium])
    pos = addr - premium + rows[addr].imm_offset
    assert corrupt[pos] == 8
    corrupt[pos] = value
    _, changed = stores(bytes(corrupt))
    mismatch = [x[0] for x, y in zip(actual, expected(changed), strict=True) if x != y]
    assert mismatch == failures
    print(f"REJECT {addr:#x} displacement immediate 8 -> 16: {mismatch}")
print("PASS 5 records, 3 caller checks, 2 corruptions")
