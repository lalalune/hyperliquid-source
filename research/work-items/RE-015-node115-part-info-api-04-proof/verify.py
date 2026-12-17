"""Static #115 unit dispatch, buffered content edges and independent Rust probe."""
import hashlib
import io
import platform
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

packet = Path(__file__).resolve().parent
sys.path.insert(0, str(packet.parents[2] / "tools"))
from fde_extents import eh_frame_records

if not __debug__:
    sys.exit("run without -O")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == digest
print("RE-015 #3921 node115", digest)
print(platform.python_version(), "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(io.BytesIO(data))
_, fdes = eh_frame_records(data)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, size):
    off, = elf.address_offsets(va, size)
    return data[off:off + size]


def body(start):
    end, = [f["end"] for f in fdes if f["start"] == start]
    code = read(start, end - start)
    ins = {i.address: i for i in md.disasm(code, start)}
    assert sum(i.size for i in ins.values()) == len(code)
    print(f"FDE {start:x}..{end:x}", len(ins), hashlib.sha256(code).hexdigest())
    return ins


def table(base, n, ins):
    entries = [base + x for x in struct.unpack(f"<{n}i", read(base, n * 4))]
    assert all(dest in ins for dest in entries)
    return entries


def rip(i):
    assert i.operands[1].mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + i.disp


def want(ins, addr, expected):
    i = ins[addr]
    actual = f"{i.mnemonic} {i.op_str}"
    assert actual == expected, (hex(addr), actual, expected)
    print(f"{addr:x} {i.bytes.hex()} {actual}")


def path(ins, start, taken, stop):
    """Follow direct blocks through the selected branch until the named instruction."""
    for _ in range(64):
        i = ins[start]
        yield i
        if stop(i):
            return
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM
            if i.mnemonic == "jmp" or taken(i):
                start = i.operands[0].imm
                continue
        assert i.mnemonic != "ret"
        start += i.size
    raise AssertionError("path budget")


enc = body(0x273bf30)
dec = body(0x273ebc0)
visitor = body(0x1fd1cd0)
finish = body(0x21def40)
length = body(0x2cf1300)
matcher = body(0x2744200)
for ins, addr, base, n in [(enc, 0x273bf5f, 0x5f45d0, 55),
                           (dec, 0x273ec46, 0x5f46ac, 55),
                           (visitor, 0x1fd1ce4, 0x5da5b0, 22)]:
    assert rip(ins[addr]) == base
    want(ins, addr + 7, "movsxd rax, dword ptr [rcx + rax*4]")
    want(ins, addr + 11, "add rax, rcx")
    want(ins, addr + 14, "jmp rax")
    print(f"{addr:x} -> {base:x} entries={n}")
serialize = table(0x5f45d0, 55, enc)
parse = table(0x5f46ac, 55, dec)
content = table(0x5da5b0, 22, visitor)
assert content[20:] == [0x1fd1dae, 0x1fd1d18]
want(dec, 0x273ec43, "movzx eax, al")
want(visitor, 0x1fd1ce1, "movzx eax, byte ptr [rdi]")
want(enc, 0x273bf43, "movabs r15, 0x8000000000000005")
want(enc, 0x273bf50, "lea rcx, [rax + r15]")
want(enc, 0x273bf54, "add rcx, -4")
want(enc, 0x273bf58, "sar rax, 0x3f")
want(enc, 0x273bf5c, "and rax, rcx")
assert rip(matcher[0x2744a89]) == 0x643a9e0
want(matcher, 0x2744a90, "mov ecx, 0x37")
slots = {off: addend for off, kind, addend in
         struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
         if kind == 8 and 0x643a9e0 <= off < 0x643ad50}
tags = [read(slots[a], int.from_bytes(read(a + 8, 8), "little")).decode()
        for a in range(0x643a9e0, 0x643ad50, 16)]
assert len(set(tags)) == 55


def unit_rows(entries):
    result = {}
    for k, entry in enumerate(entries):
        prefix = list(path(dec, entry, lambda i: False, lambda i: i.mnemonic == "call"))
        call = prefix[-1]
        if call.op_str != "0x1fd1cd0":
            continue
        refs = [rip(i) for i in prefix if i.mnemonic == "lea" and i.op_str.startswith("rax,")]
        assert read(refs[0], 15) == b"NodeInfoRequest"
        name = read(refs[1], prefix[-4].operands[1].imm).decode()
        store = lambda i: i.mnemonic == "mov" and i.op_str.startswith("qword ptr [rbx],")
        success = list(path(dec, entry, lambda i: i.mnemonic == "je", store))
        failure = list(path(dec, entry, lambda i: i.mnemonic == "jne", store))
        assert success[len(prefix)].op_str == "rax, rax"
        assert failure[-2].mnemonic in ("movabs", "mov")
        assert any(i.op_str == "qword ptr [rbx + 8], rax" for i in failure)
        for arm, expected in [(success, k - 1), (failure, 54)]:
            reg = arm[-1].op_str.split(", ")[1]
            value, = [i.operands[1].imm for i in arm if i.mnemonic == "movabs"
                      and i.op_str.startswith(reg + ",")]
            value += sum(i.operands[1].imm for i in arm if i.mnemonic == "add"
                         and i.op_str.startswith(reg + ","))
            assert value % (1 << 64) == (1 << 63) + expected, ("niche", k)
        out = list(path(enc, serialize[k], lambda i: i.mnemonic == "jne",
                        lambda i: i.mnemonic == "call" and i.op_str == "0x26ec2b0"))
        assert out[2].op_str == "edx, 1"
        assert read(rip(out[-6]), 4) == b"type"
        assert read(rip(out[-5]), out[-2].operands[1].imm).decode() == tags[k]
        result[k] = (entry, call.address, serialize[k], out[-1].address, name)
    return result


rows = unit_rows(parse)
assert len(rows) == 14
for k, (entry, call, start, end, name) in rows.items():
    print(f"{k:2} {entry:x} {call:x}->1fd1cd0 {start:x} {end:x}->26ec2b0 {name} {tags[k]}")
bad = parse.copy()
bad[5], bad[10] = bad[10], bad[5]
try:
    unit_rows(bad)
except AssertionError as error:
    assert error.args == (("niche", 5),)
    print("corrupt dispatch swap 5/10 rejected", error)
else:
    raise AssertionError("corrupt dispatch survived")

# Sequence length, map stride, key/value consumption and terminal cursor check.
for addr, expected in [
    (0x1fd1db6, "mov rbx, qword ptr [rdi + 0x18]"),
    (0x1fd1dbd, "shl rdx, 5"),
    (0x1fd1ddf, "test rbx, rbx"),
    (0x1fd1de2, "jne 0x1fd1fbd"),
    (0x1fd1de8, "xor eax, eax"),
    (0x1fd1fbd, "mov qword ptr [rsp], 0"),
    (0x1fd1fcf, "mov rdi, rbx"),
    (0x1fd1fd2, "call 0x2cf1300"),
    (0x1fd1d20, "mov rcx, qword ptr [rdi + 0x18]"),
    (0x1fd1d27, "shl r13, 6"),
    (0x1fd1d54, "je 0x1fd1e90"),
    (0x1fd1d5e, "add r15, 0x40"),
    (0x1fd1d64, "jne 0x1fd1def"),
    (0x1fd1e55, "call 0x21d8eb0"),
    (0x1fd1e5d, "call 0x21d8eb0"),
    (0x1fd1e65, "je 0x1fd1e7c"),
    (0x1fd1e6b, "add r15, 0x40"),
    (0x1fd1e78, "jne 0x1fd1e20"),
    (0x1fd1e81, "mov r15, qword ptr [rsp + 0x30]"),
    (0x1fd1e86, "mov qword ptr [rsp + 0x60], r15"),
    (0x1fd1e95, "call 0x21def40"),
]:
    want(visitor, addr, expected)
for addr, expected in [
    (0x21def50, "mov r15, qword ptr [rbx + 0x28]"),
    (0x21def54, "mov r14, qword ptr [rbx + 0x38]"),
    (0x21def5d, "cmp r14, r15"),
    (0x21def60, "je 0x21defa8"),
    (0x21def86, "call 0x2cf1300"),
    (0x21defa8, "xor eax, eax"),
]:
    want(finish, addr, expected)
fmt = read(rip(length[0x2cf133c]), 31)
assert b"invalid length " in fmt and b", expected " in fmt
print("length format", fmt)

with tempfile.TemporaryDirectory(dir="work") as tmp:
    exe = Path(tmp) / "probe"
    lib = Path(tmp) / "libnode115_info_request_value.rlib"
    rust = ["rustc", "+1.95.0", "--edition=2024", "-O"]
    for args in [
        ["--crate-type=lib", "--crate-name=node115_info_request_value",
         "src/node115-info-request-value/src/lib.rs", "-o", str(lib)],
        [str(packet / "probe.rs"), "--extern", f"node115_info_request_value={lib}",
         "-o", str(exe)],
    ]:
        subprocess.run(rust + args, check=True)
    lines = subprocess.check_output([exe, *tags], text=True).splitlines()
    for k, (tag, line) in enumerate(zip(tags, lines, strict=True)):
        name = rows[k][-1] if k in rows else "other"
        if k == 41:
            assert name == "AllBoleReserveStates"
            name = "AllBorrowLendReserveStates"
        assert line == f"{tag} {name}", (k, line, name)
    print("Rust PASS 14 unit tags x (maps 0/2, sequences 0/1/2, to_value), 41 non-unit tags")

# Invert the actual sequence guard in an isolated instruction buffer. Decode
# again at the same VA so failure cannot be attributed to a changed target.
guard = 0x1fd1de2
changed = bytearray(visitor[guard].bytes)
assert changed[:2] == b"\x0f\x85"
changed[1] = 0x84
fault, = md.disasm(bytes(changed), guard)
assert fault.mnemonic == "je" and fault.op_str == visitor[guard].op_str
try:
    want({guard: fault}, guard, "jne 0x1fd1fbd")
except AssertionError as error:
    print("corrupt guard rejected", changed.hex(), error)
else:
    raise AssertionError("inverted guard survived")
