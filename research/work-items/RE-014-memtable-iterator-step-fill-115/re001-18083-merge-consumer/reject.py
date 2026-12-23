"""RE-001 #18083. Static status propagation after a rejected reader input."""
import contextlib
import io
from pathlib import Path
import runpy
import subprocess

import capstone

with contextlib.redirect_stdout(io.StringIO()):
    success = runpy.run_path(str(Path(__file__).with_name("consume.py")))
prior = success["inline"]["prior"]
with contextlib.redirect_stdout(io.StringIO()) as raw:
    blob, extra, rel = success["load"](
        {0x5f05680: 0x5f0573b, 0x61cf610: 0x61cf64f}, {"00000000064cc6b0"})
for line in raw.getvalue().splitlines():
    if not line.startswith(("5f0", "61c")):
        print(line)
assert rel[success["child"]+0x68] == 0x5f05680
plt = subprocess.check_output(["objdump", "-d", "--start-address=0x63f0a80",
                               "--stop-address=0x63f1960", prior["NODE"]], text=True)
for a, name in [(0x63f0a80, "strlen"), (0x63f0e30, "_Znam"),
                (0x63f1950, "__strncpy_chk"), (0x63f0dc0, "_ZdaPv")]:
    label = f"{a:016x} <{name}@plt>:"
    assert label in plt
    print(label)

code = {**success["code"], **extra}
# Decisions for the nonnull status detail, empty previous status and one child.
taken = {0x5f056d8, 0x617d8ae, 0x617db0a, 0x617d8e5, 0x617d90c,
         0x617d95b, 0x617d98a}
calls = [0x617d895, 0x5f056bc, 0x61cf621, 0x61cf62d, 0x61cf63e,
         0x617dae6, 0x61cf621, 0x61cf62d, 0x61cf63e, 0x617d8b9, 0x617d93b]


def verify(c, verbose=False):
    def expect(a, op):
        i = c[a]
        assert i.mnemonic + " " + i.op_str == op, hex(a)

    expect(0x617d884, "jne 0x617da28")
    expect(0x617d88d, "lea rdi, [rsp + 0x10]")
    expect(0x617d895, "call qword ptr [rax + 0x68]")
    expect(0x5f0569b, "mov eax, dword ptr [rsi + 0x68]")
    expect(0x5f056a0, "movzx eax, word ptr [rsi + 0x6c]")
    expect(0x5f056ac, "mov rsi, qword ptr [rsi + 0x70]")
    expect(0x5f056d1, "mov qword ptr [rbx + 8], rax")
    expect(0x61cf621, "call 0x63f0a80")
    expect(0x61cf626, "lea rbx, [rax + 1]")
    expect(0x61cf62d, "call 0x63f0e30")
    expect(0x61cf63e, "call 0x63f1950")
    expect(0x617d898, "cmp byte ptr [rsp + 0x10], 0")
    expect(0x617d8a4, "cmp byte ptr [rbx + 0xb8], 0")
    expect(0x617dac5, "mov word ptr [rbx + 0xb8], dx")
    expect(0x617dad0, "mov dword ptr [rbx + 0xba], edx")
    expect(0x617db00, "mov qword ptr [rbx + 0xc0], rax")
    expect(0x617d8b9, "call 0x63f0dc0")
    expect(0x617da60, "sub rcx, 1")
    expect(0x617da64, "mov qword ptr [rbx + 0xd0], rcx")
    expect(0x617d98a, "je 0x617da20")
    expect(0x617da20, "xor eax, eax")
    path = []
    sites = []

    def walk(pc):
        while len(path) < 300:
            path.append(pc)
            i = c[pc]
            if verbose:
                print(f"{pc:x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}".rstrip())
            if i.mnemonic == "ret":
                return
            if i.mnemonic == "call":
                sites.append(pc)
                target = rel[0x64cc6b0] if pc == 0x617d895 else i.operands[0].imm
                if target in c:
                    walk(target)
            if i.mnemonic == "jmp" or pc in taken:
                assert i.group(capstone.CS_GRP_JUMP)
                pc = i.operands[0].imm
            else:
                pc += i.size
        raise AssertionError("route exceeded bound")

    walk(0x617d874)
    assert sites == calls
    assert taken | {0x617d967, 0x617da20, 0x617da0f} <= set(path)
    assert not set(path).intersection({0x617da28, 0x617d9cb, 0x617d9ee, 0x617d223})


    return sites


sites = verify(code, True)
status = prior["args"][1].to_bytes(6, "little")
count = 1 - code[0x617da60].operands[1].imm
assert count == 0 and sites.count(0x617d8b9) == 1
assert prior["args"][1] == 2
for a, size in [(0x95fa40, 45), (0x95cfd0, 35), (0x958640, 34)]:
    detail = blob[a:a+size]
    assert len(detail) == size and b"\0" not in detail
    copies = [size + code[0x61cf626].operands[1].mem.disp
              for site in sites if site == 0x61cf62d]
    assert copies == [size+1, size+1]
    print(hex(a), detail.hex(), "status=" + status.hex(), "copy_sizes", *copies,
          f"temporary_frees={sites.count(0x617d8b9)} count={count} AL=0")
for a, index in [(0x617d895, 2), (0x61cf626, -1), (0x617dad0, 2),
                 (0x617da60, -1), (0x617d98a, 1)]:
    b = bytearray(code[a].bytes)
    b[index] ^= 1
    changed, = success["md"].disasm(b, a)
    try:
        verify({**code, a: changed})
    except AssertionError:
        print("rejected", hex(a), b.hex())
    else:
        raise AssertionError(hex(a))
