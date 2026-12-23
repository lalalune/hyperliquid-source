"""Static #115 gate to paired ratio proof. Run from checkout root."""
from hashlib import sha256
from pathlib import Path
import re
import struct
import subprocess

import capstone
import elftools
from elftools.elf.elffile import ELFFile

TARGET = Path("artifacts/node/115/hl-node")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GATE, SLOT, PAIR = 0x434f790, 0x64e71b8, 0x5a090d0
ENDS = {GATE: 0x434f901, PAIR: 0x5a09428, 0x54a9c70: 0x54b66a2, 0x54b66b0: 0x54c2ae8}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def frames():
    found = []
    with subprocess.Popen(["readelf", "-wf", TARGET], stdout=subprocess.PIPE) as proc:
        for line in proc.stdout:
            if b" FDE " in line:
                m = re.search(rb"pc=([0-9a-f]+)\.\.([0-9a-f]+)", line)
                if m and int(m[1], 16) in ENDS:
                    found.append((int(m[1], 16), int(m[2], 16)))
                    print(line.decode().strip())
    check(proc.returncode == 0 and sorted(found) == sorted(ENDS.items()), "FDE ranges")


def decode(base, data):
    ins = {i.address: i for i in MD.disasm(data, base)}
    check(sum(i.size for i in ins.values()) == len(data), "incomplete decode")
    return ins


def rip(i):
    mem = i.operands[-1].mem
    check(mem.base == capstone.x86.X86_REG_RIP, "expected RIP")
    return i.address + i.size + mem.disp


def expect(ins, addr, text):
    i = ins[addr]
    check(i.mnemonic + " " + i.op_str == text, f"{addr:#x} expected {text}")


def dump(ins, left, right):
    for p, i in ins.items():
        if left <= p < right:
            print(f"{p:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}".rstrip())


def pair(ins):
    # All intraprocedural normal edges, assuming calls return.
    todo, seen = [PAIR], set()
    while todo:
        p = todo.pop()
        if p in seen:
            continue
        seen.add(p)
        i = ins[p]
        if i.mnemonic.startswith("j"):
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret"):
            todo.append(p + i.size)
    check(all(p in seen or i.mnemonic == "nop" for p, i in ins.items()), "unvisited block")
    for p in (0x5a091f9, 0x5a09391):
        check(ins[p].mnemonic == "call" and rip(ins[p]) == SLOT, "gate slot")
    for p, text in {
        0x5a0910f: "lea rcx, [r14 + 0x90]", 0x5a092a1: "lea rcx, [r14 + 0x90]",
        0x5a091ef: "mov ecx, 1", 0x5a0938a: "xor ecx, ecx",
        0x5a09206: "jne 0x5a09271", 0x5a0939e: "jne 0x5a093ee",
        0x5a09224: "jne 0x5a09130", 0x5a093bc: "jne 0x5a092c0",
        0x5a09404: "mov byte ptr [rax], dl", 0x5a0940a: "mov qword ptr [rax + 8], rbx",
        0x5a0940e: "mov byte ptr [rax + 0x10], cl",
        0x5a09415: "mov qword ptr [rax + 0x18], rsi",
    }.items():
        expect(ins, p, text)
    return len(seen)


def consumer(ins, site, out, source, fail, join):
    rows = [i for p, i in ins.items() if site - 21 <= p < join]
    check(join in ins and fail in ins, "consumer boundaries")
    def stack(offset):
        return f"[rsp + {out + offset:#x}]"

    prefix = [
        "lea rdi, " + stack(0), f"lea rsi, [rsp + {source:#x}]",
        "mov rdx, qword ptr [rsp + 0x18]", f"call {PAIR:#x}",
        "test byte ptr " + stack(0) + ", 1", f"jne {fail:#x}",
        "test byte ptr " + stack(16) + ", 1", f"jne {fail:#x}",
        "mov rax, qword ptr " + stack(24), None, "test rax, rax", f"je {join:#x}",
        "movsd xmm0, qword ptr " + stack(8), None, "unpcklps xmm0, xmm1", None,
        "subpd xmm0, xmm2", "movapd xmm3, xmm0", "unpckhpd xmm3, xmm0",
        "addsd xmm3, xmm0", "movq xmm0, rax", "punpckldq xmm0, xmm1",
        "subpd xmm0, xmm2", "movapd xmm1, xmm0", "unpckhpd xmm1, xmm0",
        "addsd xmm1, xmm0", "divsd xmm3, xmm1",
    ]
    check(len(rows) == len(prefix) and rows[3].address == site, "ratio extent")
    for i, text in zip(rows, prefix):
        if text:
            expect(ins, i.address, text)
    for n, op, dest, ptr in [(9, "movsd", "xmm3", 0x4592b0),
                             (13, "movsd", "xmm1", 0x451210),
                             (15, "movapd", "xmm2", 0x450170)]:
        i = rows[n]
        check(i.mnemonic == op and i.op_str.startswith(dest + ",") and rip(i) == ptr,
              "ratio constants")
    dump(ins, site - 21, join)


def main():
    with TARGET.open("rb") as f:
        digest = sha256(f.read()).hexdigest()
        check(digest == DIGEST, "wrong artifact")
        elf = ELFFile(f)
        print(digest, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
        frames()
        rel = elf.get_section_by_name(".rela.dyn").data()
        matches = [r for r in struct.iter_unpack("<QQq", rel) if r[0] == SLOT]
        check(matches == [(SLOT, 8, GATE)], "relative relocation")
        print(f"R_X86_64_RELATIVE {SLOT:#x} -> {GATE:#x}")
        for p, data in [(0x4592b0, struct.pack("<d", 1.0)),
                        (0x451210, struct.pack("<II", 0x43300000, 0x45300000)),
                        (0x450170, struct.pack("<dd", 2**52, 2**84))]:
            f.seek(next(elf.address_offsets(p, len(data))))
            check(f.read(len(data)) == data, "constant")
            print(hex(p), data.hex())
        bodies = {}
        for start, end in ENDS.items():
            f.seek(next(elf.address_offsets(start, end - start)))
            data = f.read(end - start)
            bodies[start] = decode(start, data)
            print(hex(start), len(data), len(bodies[start]), sha256(data).hexdigest())
            if start == PAIR:
                original = data
        dump(bodies[GATE], GATE, 0x434f7bf)
        dump(bodies[GATE], 0x434f82c, 0x434f84a)
        print("pair reachable", pair(bodies[PAIR]))
        dump(bodies[PAIR], PAIR, ENDS[PAIR])
        consumer(bodies[0x54a9c70], 0x54b4852, 0x250, 0x160, 0x54b4c69, 0x54b48d1)
        consumer(bodies[0x54b66b0], 0x54c0ddb, 0x1e0, 0x120, 0x54c11dc, 0x54c0e5a)
        # Bypass the outer digest deliberately to exercise the semantic checks.
        for p, error in [(0x5a091f0, "0x5a091ef expected mov ecx, 1"),
                         (0x5a09393, "gate slot")]:
            bad = bytearray(original)
            bad[p - PAIR] ^= 1
            try:
                pair(decode(PAIR, bytes(bad)))
            except ValueError as exc:
                check(str(exc) == error, "unexpected rejection")
                print("rejected", hex(p), exc)
            else:
                raise ValueError("corruption accepted")


if __name__ == "__main__":
    main()
