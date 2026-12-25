"""RE-001 #18083. Static singleton route, no target execution."""
import contextlib
import io
from pathlib import Path
import runpy

import capstone

parent = Path(__file__).resolve().parents[1]
with contextlib.redirect_stdout(io.StringIO()):
    inline = runpy.run_path(str(parent / "re001-18083-reader/inline.py"))
load = inline["prior"]["load"]
rip = inline["prior"]["rip"]
merge, child = 0x64d6340, 0x64cc648
guards = {0x617d847: (0x38, 0x64ee008), 0x617d975: (0x10, 0x64edfe8),
          0x617d9a1: (0x50, 0x64edff0), 0x617d9bc: (0x80, 0x64edff8)}
slots = {merge+64, child+64, child+184}
for offset, got in guards.values():
    slots.update([merge+offset, got])
windows = {0x617d820: 0x617db5f, 0x61753d0: 0x61758ce,
           0x617d140: 0x617d37a, 0x5df7640: 0x5df7647}
with contextlib.redirect_stdout(io.StringIO()) as raw:
    _, code, rel = load(windows, {f"{a:016x}" for a in slots})
for line in raw.getvalue().splitlines():
    if not line.startswith(("617", "5df")):
        print(line)
assert rel[merge+64] == 0x617d820 and rel[child+64] == 0x5f08790
assert rel[child+184] == 0x5df7640
assert inline["c"][0x5f08799].op_str == "rbp, rsi"


def check(c, table, verbose=False):
    def expect(a, text):
        i = c[a]
        assert (i.mnemonic + " " + i.op_str).strip() == text, hex(a)

    for a, (offset, got) in guards.items():
        assert c[a].mnemonic == "cmp" and rip(c[a]) == got
        assert table[merge+offset] == table[got]
    expect(0x617d827, "mov rbp, rsi")
    expect(0x617d85e, "mov r12, qword ptr [rbx + 0xb0]")
    expect(0x617d865, "mov rdi, qword ptr [r12]")
    expect(0x617d869, "lea rsi, [r12 + 8]")
    expect(0x617d86e, "mov rax, qword ptr [rdi]")
    expect(0x617d871, "call qword ptr [rax + 0x40]")
    expect(0x617d874, "mov byte ptr [r12 + 0x20], al")
    expect(0x617d880, "cmp byte ptr [rax + 0x20], 0")
    expect(0x617d884, "jne 0x617da28")
    expect(0x617d895, "call qword ptr [rax + 0x68]")
    expect(0x617da28, "lea rdi, [rbx + 0xc8]")
    expect(0x617da2f, "xor esi, esi")
    expect(0x617582b, "jb 0x617542d")
    expect(0x6175562, "mov qword ptr [rax], rbp")
    expect(0x617d18a, "cmp dword ptr [rax + 0x50], 1")
    expect(0x617d210, "cmp qword ptr [rbx + 0xa8], 0")
    expect(0x617d223, "call qword ptr [rax + 0xb8]")
    expect(0x5df7644, "xor eax, eax")
    expect(0x617d967, "mov qword ptr [rbx + 0xb0], rdx")
    expect(0x617d990, "cmp byte ptr [rbx + 0xb8], 0")
    expect(0x617d9ee, "mov eax, 1")
    # Taken decisions under the singleton assumptions documented in README.
    taken = {0x617d884, 0x6175416, 0x617583b, 0x617d1c5, 0x617d18e, 0x617d22b}
    visited = set()
    calls = {0x617d871: table[child+64], 0x617da31: 0x61753d0,
             0x617d93b: 0x617d140, 0x617d223: table[child+184]}

    def walk(pc):
        while True:
            assert pc not in visited
            visited.add(pc)
            i = c[pc]
            if verbose:
                print(f"{pc:x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}".rstrip())
            if i.mnemonic == "ret":
                return
            if i.mnemonic == "call":
                target = calls[pc]
                if i.operands[0].type == capstone.x86.X86_OP_IMM:
                    assert i.operands[0].imm == target
                if target != 0x5f08790:
                    walk(target)
            if i.mnemonic == "jmp" or pc in taken:
                assert i.group(capstone.CS_GRP_JUMP)
                pc = i.operands[0].imm
            else:
                pc += i.size

    walk(table[merge+64])
    assert taken | calls.keys() | guards.keys() | {0x617da0f, 0x617d9ee} <= visited
    assert 0x617d895 not in visited
    # Transfer only the four load/store pairs, keeping padding poisoned.
    for data in map(bytes.fromhex, ("888080808000", "8080808000", "8880808010")):
        ok, (ptr, size, tag) = inline["outputs"](inline["c"], data)
        assert ok
        fields = (0 if ptr is None else 0x10000+ptr).to_bytes(8, "little")
        fields += size.to_bytes(8, "little") + tag.to_bytes(2, "little")
        wrapper = bytes(8) + fields
        out = bytearray([0xcc]*24)
        for src, dst, reg, low in [(0x617d9c3, 0x617d9cb, "rcx", "rcx"),
                                   (0x617d9c7, 0x617d9cf, "rdx", "rdx"),
                                   (0x617d9e0, 0x617d9e4, "eax", "al"),
                                   (0x617d9e7, 0x617d9eb, "eax", "al")]:
            assert {src, dst} <= visited
            read, write = c[src], c[dst]
            assert read.mnemonic == ("movzx" if low == "al" else "mov")
            assert write.mnemonic == "mov"
            assert read.reg_name(read.operands[0].reg) == reg
            assert write.reg_name(write.operands[1].reg) == low
            x, y = read.operands[1], write.operands[0]
            assert read.reg_name(x.mem.base) == "rdx" and not x.mem.index
            assert write.reg_name(y.mem.base) == "rbp" and not y.mem.index
            assert x.size == y.size and x.mem.disp == y.mem.disp+8
            out[y.mem.disp:y.mem.disp+y.size] = wrapper[x.mem.disp:x.mem.disp+x.size]
        assert out == fields + bytes([0xcc]*6)
        if verbose:
            print(data.hex(), "AL=1", out.hex())


check(code, rel, True)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
for a, pos in [(0x617d869, -1), (0x617d884, 1), (0x617582b, 1),
               (0x617d223, 2), (0x617d9cf, -1), (0x617d9eb, -1)]:
    b = bytearray(code[a].bytes)
    b[pos] ^= 1
    changed, = md.disasm(b, a)
    try:
        check({**code, a: changed}, rel)
    except AssertionError:
        print("rejected", hex(a), b.hex())
    else:
        raise AssertionError(hex(a))
