"""Static path witnesses for RE-001 #18083. No target execution."""
import contextlib
import io
from pathlib import Path
import runpy

import capstone

parent = Path(__file__).resolve().parents[1]
with contextlib.redirect_stdout(io.StringIO()):
    prior = runpy.run_path(str(parent / "re001-18083-skiplist-buffer/resolve.py"))


def decode(bounds, slots):
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        _, c, r = prior["load"](bounds, {f"{a:016x}" for a in slots})
    for line in buf.getvalue().splitlines():
        if not line.startswith(("5e", "5f", "617")):
            print(line)
    assert slots == r
    return c


def walk(c, start, stop, decisions):
    """Explicit branch outcomes, calls summarized separately."""
    a = start
    path = []
    choices = iter(decisions)
    while a != stop:
        i = c[a]
        path.append(a)
        assert len(path) < 500
        a += i.size
        if i.mnemonic.startswith("j"):
            if i.mnemonic == "jmp" or int(next(choices)):
                a = i.operands[0].imm
        elif i.mnemonic == "ret":
            assert stop is None
            break
    assert next(choices, None) is None
    return path


def audit(c, paths, checks, mutations):
    def check(code):
        for a, expected in checks.items():
            i = code[a]
            assert (i.mnemonic + " " + i.op_str).strip() == expected, hex(a)

    check(c)
    seen = set()
    for label, path in paths.items():
        print(label, len(path), "steps (previously printed instructions omitted)")
        for a in path:
            if a not in seen:
                i = c[a]
                print(f"{a:x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}".rstrip())
                seen.add(a)
    assert checks.keys() <= seen
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a in mutations:
        b = bytearray(c[a].bytes)
        b[-1] ^= 1
        i, = md.disasm(b, a)
        try:
            check({**c, a: i})
        except AssertionError as exc:
            assert str(exc) == hex(a)
            print("rejected", hex(a), b.hex(), i.mnemonic, i.op_str)
        else:
            raise AssertionError(hex(a))


def build():
    c = decode({0x5ed01f0: 0x5ed2238, 0x5ecf650: 0x5ecf7d5,
                0x6174090: 0x61744c4, 0x6173a40: 0x6173c53,
                0x5f09880: 0x5f099a7, 0x5f04de0: 0x5f04df4},
               {0x64cc658: 0x5f04de0, 0x64cc660: 0x5f081d0, 0x64cc688: 0x5f08790,
                0x64d6358: 0x617d5b0, 0x64d6380: 0x617d820})
    assert prior["rip"](c[0x61740f8]) + 16 == 0x64d6340
    assert prior["rip"](c[0x5f098b6]) + 16 == 0x64cc648
    paths = {}
    for n in (1, 2):
        # Short array, growth on each append, null companion.
        # Both per-entry comparison fields equal 2**56-1.
        path = walk(c, 0x5ed0391, 0x5ed0659,
                    "0" + "0110"*(n-1) + "0111" + "0" + "0100"*(n-1) + "0101")
        assert path.count(0x5ed043d) == path.count(0x5ed050b) == n
        paths[f"caller n={n}"] = path
    paths["child"] = walk(c, 0x5f09880, None, "1")
    paths["initial validity"] = walk(c, 0x5f04de0, None, "1")
    paths["append first"] = walk(c, 0x5ecf650, None, "010010")
    paths["append second"] = walk(c, 0x5ecf650, None, "000110")
    paths["factory one"] = walk(c, 0x6174090, None, "01")
    paths["factory two"] = walk(c, 0x6174090, None, "0000110111")
    paths["two wrappers"] = walk(c, 0x6173a40, None, "01011011")
    assert paths["factory two"].count(0x6174280) == 2
    assert paths["two wrappers"].count(0x6173b9c) == 2
    audit(c, paths, {
        0x5f098ff: "mov eax, 0x100", 0x5f09904: "mov word ptr [rbx + 0x58], ax",
        0x5f04de4: "movzx eax, byte ptr [rdi + 0x58]", 0x6174245: "je 0x6174263",
        0x5ed043d: "call 0x5f09880", 0x5f09957: "mov rax, rbx",
        0x5ed0442: "mov qword ptr [rbp - 0xfe0], rax",
        0x5ed050b: "call 0x5ecf650", 0x5ecf6b4: "mov rax, qword ptr [r15]",
        0x5ecf6c3: "mov qword ptr [rcx + rdx], rax",
        0x5ecf742: "call 0x63f0a70", 0x5ecf6f0: "mov qword ptr [rbp + 8], r15",
        0x5ed0615: "sar rdx, 3", 0x5ed0639: "call 0x6174090",
        0x61740b5: "cmp edx, 1", 0x61740b8: "je 0x6174498",
        0x6174498: "mov rbx, qword ptr [rsi]", 0x61742a0: "mov rax, rbx",
        0x6174107: "add rax, 0x10", 0x617410f: "mov qword ptr [rbx], rax",
        0x617412e: "mov qword ptr [rbx + 0x118], rax",
        0x61741d6: "mov qword ptr [rbx + 0xd0], 0",
        0x6174224: "call 0x6173a40", 0x6173b93: "mov ecx, 0xb",
        0x6173b98: "add rdx, 0x58", 0x6173c30: "mov qword ptr [r13 + 8], rax",
        0x6174274: "mov rdi, qword ptr [r14 + rbp*8]",
        0x6174280: "mov qword ptr [r12], rdi", 0x6174267: "add r13, 0x58",
        0x5ed0656: "call qword ptr [rax + 0x18]",
    }, [0x5ed043d, 0x5ed0615, 0x61740b5, 0x61740b8, 0x6173b93, 0x6174267, 0x5ed0656])


if __name__ == "__main__":
    build()
