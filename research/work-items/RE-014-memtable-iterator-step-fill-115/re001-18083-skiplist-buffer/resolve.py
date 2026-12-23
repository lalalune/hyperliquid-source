"""Static #115 dispatch evidence. Run with python3 -B from repository root."""
import hashlib
import platform
import re
import subprocess
from pathlib import Path

import capstone

NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load(windows, slots):
    if not __debug__:
        raise RuntimeError("enable assertions")
    blob = NODE.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == SHA

    def read(option):
        return subprocess.check_output(["readelf", option, NODE], text=True)

    print(SHA, platform.system(), platform.machine(), platform.python_version(),
          capstone.__version__, read("--version").splitlines()[0])
    sections = read("-WS").splitlines()
    for name in (".text", ".rodata"):
        row, = [s for s in sections if f" {name} " in s]
        print(row)
        start, offset, size = [int(v, 16) for v in row.split("PROGBITS")[1].split()[:3]]
        if name == ".text":
            text, delta, limit = start, start-offset, start+size
        else:
            assert offset == start and start <= 0x975180 < 0x975220 <= start+size
    rel = {}
    for row in read("-Wr").splitlines():
        if row[:16] in slots:
            print(row)
            a, _, kind, v = row.split()
            assert kind == "R_X86_64_RELATIVE" and int(a, 16) not in rel
            rel[int(a, 16)] = int(v, 16)
    assert len(rel) == len(slots)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    code = {}
    for row in read("-wf").splitlines():
        m = re.search(r" FDE .*pc=([0-9a-f]+)\.\.([0-9a-f]+)", row)
        if not m:
            continue
        a, b = (int(v, 16) for v in m.groups())
        if a not in windows:
            continue
        assert text <= a < b == windows[a] <= limit
        print(row)
        for i in md.disasm(blob[a-delta:b-delta], a):
            assert i.address == a and a not in code
            code[a] = i
            print(f"{a:x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}".rstrip())
            a += i.size
        assert a == b
    assert windows.keys() <= code.keys()
    return blob, code, rel


def rip(i):
    mem = i.operands[-1].mem
    assert mem.base == capstone.x86.X86_REG_RIP
    return i.address + i.size + mem.disp


def verify(blob, c, r, verbose=False):
    def expect(a, s):
        assert (c[a].mnemonic + " " + c[a].op_str).rstrip() == s, hex(a)

    outer = rip(c[0x5f098b6]) + 16
    expect(0x5f098ce, "add rax, 0x10")
    expect(0x5f098d6, "mov qword ptr [rbx], rax")
    assert outer == 0x64cc648 and r[outer+64] == 0x5f08790
    assert r[outer+80] == r[rip(c[0x5f0883d])] == 0x5f05e10
    rep = 0x64d26e8  # conditional input from RE-001-skiplist-rep-factory-115
    expect(0x5f09940, "mov rdi, qword ptr [rbp + 0xa50]")
    expect(0x5f0994d, "call qword ptr [rax + 0x90]")
    expect(0x5f09953, "mov qword ptr [rbx + 0x50], rax")
    expect(0x5f09987, "mov rdx, qword ptr [rax + 0x98]")
    expect(0x5f09995, "je 0x5f0994d")
    expect(0x5f09997, "call rdx")
    assert r[rep+152] == r[rip(c[0x5f0998e])] == 0x5f04d80
    assert r[rep+144] == 0x6063070
    expect(0x606307b, "cmp qword ptr [rbx + 0x50], 0")
    expect(0x6063080, "je 0x60630e0")
    for a, slot in [(0x5f087ee, 32), (0x5f087f8, 16), (0x5f0884a, 24)]:
        expect(a, "mov rdi, qword ptr [rbx + 0x50]")
        expect(a+4, "mov rax, qword ptr [rdi]")
        expect(a+7, f"call qword ptr [rax + {slot:#x}]")
    expect(0x5f0885e, "movzx eax, byte ptr [rax]")
    for zero, lea, store, field, suffix, valid, advance in [
        (True, 0x60630fc, 0x606310b, 16, b"8IteratorE", 0x6062fd0, 0x6063060),
        (False, 0x60630a2, 0x60630be, 56, b"17LookaheadIteratorE", 0x6062ff0, 0x6063df0),
    ]:
        vt = rip(c[lea])
        expect(store, "mov qword ptr [rax], rcx")
        name = blob[r[r[vt-8]+8]:][:96].split(b"\0")[0]
        assert name == b"*N7rocksdb12_GLOBAL__N_111SkipListRep" + suffix
        assert r[vt+32] == advance and r[vt+16] == valid
        buf = r[vt+24]
        assert buf == valid+16
        expect(valid+4, f"cmp qword ptr [rdi + {field:#x}], 0")
        expect(valid+9, "setne al")
        expect(valid+12, "ret")
        expect(buf+4, f"mov rax, qword ptr [rdi + {field:#x}]")
        expect(buf+8, "add rax, 8")
        expect(buf+12, "ret")
        if verbose:
            print(name.decode(), f"rep50_zero={zero} vt={vt:x} advance={advance:x}",
                  f"valid={valid:x} buffer={buf:x} result=load(inner+{field:#x})+8")


if __name__ == "__main__":
    slots = {0x64cc688, 0x64cc698, 0x64ed7b0, 0x64d2778, 0x64d2780, 0x64ed778,
             0x64d25c8, 0x64d25e0}
    slots.update(v+s for v in (0x64d2618, 0x64d2680) for s in (-8, 16, 24, 32))
    data, code, rel = load({0x5f09880: 0x5f099a7, 0x6063070: 0x606314c,
                            0x5f08790: 0x5f08a2b,
                            **{a: a+13 for a in range(0x6062fd0, 0x6063010, 16)}},
                           {f"{a:016x}" for a in slots})
    verify(data, code, rel, True)
    for slot, replacement in [(0x64d2630, 0x6063000), (0x64d2698, 0x6062ff0),
                              (0x64d2780, 0x6063070), (0x64cc698, 0x5f08790)]:
        try:
            verify(data, code, {**rel, slot: replacement})
        except AssertionError:
            print(f"rejected relocation {slot:x} -> {replacement:x}")
        else:
            raise AssertionError(hex(slot))
