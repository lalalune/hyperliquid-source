# SPDX-License-Identifier: MIT
"""Offline #115 caller proof. Run from the repository root."""
import hashlib
import json
import struct
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

TARGET = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PREV = Path(__file__).resolve().parent.parent / "RE-007-node115-risk-leverage-update"
OUTER, RESET, SIZE, UPDATE = 0x4473d10, 0x4201dd0, 0x4206f70, 0x44831a0
EXTENTS = {OUTER: 0x44770e5, RESET: 0x42020ec, SIZE: 0x4207104,
           UPDATE: 0x44834f3, 0x4483500: 0x4483860, 0x420adb0: 0x420af49,
           0x3cd25c0: 0x3cd29a3, 0x3708e80: 0x3708fbb, 0x4546900: 0x4546a15}


def check(ok, label):
    if not ok:
        raise ValueError(label)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def bodies():
    data = TARGET.read_bytes()
    check(digest(data) == SHA, "target")
    print("Linux AMD64 #115", SHA, "capstone", cs.__version__)
    with TARGET.open("rb") as stream:
        elf = ELFFile(stream)
        text = elf.get_section_by_name(".text")
        eh = elf.get_section_by_name(".eh_frame")
        check(elf["e_machine"] == "EM_X86_64", "architecture")
    # Use the index as a locator only. Both CIEs use pcrel sdata4.
    rows = Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]
    loc = {int(r[0], 16): int(r[4], 16) for r in map(str.split, rows)}
    out = {}
    for a, end in EXTENTS.items():
        va = loc[a]
        off = va - eh["sh_addr"] + eh["sh_offset"]
        length, back, delta, size = struct.unpack_from("<IIiI", data, off)
        cie = off + 4 - back
        check(eh["sh_offset"] <= cie < off and length >= 12 and
              off + length + 4 <= eh["sh_offset"] + eh["sh_size"], "frame bounds")
        hdr = data[cie+4:cie+25]
        check(hdr.startswith(bytes.fromhex("00000000017a5200017810011b")) or
              (hdr.startswith(bytes.fromhex("00000000017a504c5200017810079b"))
               and hdr[19:21] == b"\x1b\x1b"), "CIE encoding")
        check(va + 8 + delta == a and a + size == end, "FDE extent")
        start = a - text["sh_addr"]
        check(0 <= start <= text["sh_size"] - size, "text bounds")
        pos = text["sh_offset"] + start
        out[a] = data[pos:pos+size]
        print(f"FDE {va:#x} [{a:#x},{end:#x}) {size}", digest(out[a]))
    return out


def decode(raw):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    result = {}
    for a in (OUTER, RESET, SIZE, UPDATE):
        ins = list(md.disasm(raw[a], a))
        check(ins and ins[-1].address + ins[-1].size == EXTENTS[a], "decode extent")
        result.update((i.address, i) for i in ins)
    return result


def sequence(code, pc, pattern, name):
    for expected in pattern.split("|"):
        i = code[pc]
        actual = (i.mnemonic + " " + i.op_str).strip()
        check(actual == expected.strip(), name)
        pc += i.size
    return pc


def routes(code):
    # Explore direct branches. Three terminal indirect diagnostic calls are
    # stops. At 20c0 the immediately preceding xor/test forces ZF=1.
    stops = {0x42020b6, 0x42020cd, 0x42020e6}
    seq = [i for a, i in code.items() if RESET <= a < EXTENTS[RESET]]
    edges = {}
    for i in seq:
        pc = i.address
        dest = [] if i.mnemonic == "ret" or pc in stops else [pc + i.size]
        if pc in stops:
            check(i.mnemonic == "call" and "[rip" in i.op_str, "diagnostic stop")
        if i.mnemonic.startswith("j"):
            target = int(i.op_str, 16)
            if i.mnemonic == "jmp":
                dest = [target]
            else:
                dest.append(target)
        check(all(RESET <= d < EXTENTS[RESET] and d in code for d in dest), "CFG")
        edges[pc] = dest
    sequence(code, 0x42020bc, "xor ecx, ecx|test cl, cl|jne 0x4201e70", "forced ZF")
    edges[0x42020c0].pop()
    paths = [(RESET, ())]
    normal = []
    while paths:
        pc, path = paths.pop()
        check(pc not in path, "unexpected cycle")
        path += (pc,)
        if code[pc].mnemonic == "ret":
            normal.append(path)
        paths.extend((d, path) for d in edges[pc])
    return len(seq), normal


def proof(raw):
    c = decode(raw)
    count, paths = routes(c)
    sequence(c, 0x4476aa3,
             "mov rcx, qword ptr [rsp + 0xe8]|mov eax, dword ptr [rcx + 0x10]|"
             "mov dword ptr [rsp + 0x60], eax|movups xmm0, xmmword ptr [rcx]|"
             "movaps xmmword ptr [rsp + 0x50], xmm0|mov rax, qword ptr [rsp + 0x48]|"
             "mov qword ptr [rsp + 0x68], rax|lea r8, [rsp + 0x50]|"
             "mov rbx, qword ptr [rsp + 0x20]|mov rdi, rbx|mov rsi, qword ptr [rsp + 0xf8]|"
             "mov rdx, qword ptr [rsp + 8]|mov rcx, qword ptr [rsp + 0x38]|call 0x4201dd0",
             "outer tuple")
    sequence(c, 0x4201de1,
             "mov r14, r8|mov r15, rcx|mov r13, rdx|mov rbx, rsi|mov r12, rdi|"
             "lea rdi, [rsp + 8]|mov rsi, r12|mov rdx, rbx|call 0x3cd25c0|"
             "cmp dword ptr [rsp + 8], 1|jne 0x4201e26", "lookup")
    sequence(c, 0x4201e26, "lea rdi, [rsp + 0x38]|mov rsi, rbx|mov rdx, r13|call 0x420adb0",
             "default row")
    sequence(c, 0x4201e7c, "mov qword ptr [rsp + 0x48], 0", "default size")
    sequence(c, 0x420207e, "mov rcx, qword ptr [rax + 0x10]|xor r13d, r13d|"
             "xor esi, esi|test rcx, rcx|jne 0x4201f4a|jmp 0x4201f59", "insert sentinel")
    sequence(c, 0x4201f3a, "mov rcx, qword ptr [rax + 0x10]|mov r13d, dword ptr [rax + 4]|"
             "mov rsi, rcx|test rcx, rcx|je 0x4201f59|mov qword ptr [rax + 0x10], 0|"
             "xorps xmm0, xmm0|movups xmmword ptr [rax + 0x20], xmm0|"
             "cmp byte ptr [rax], 0|je 0x42020d3|mov qword ptr [rax + 8], 0|"
             "mov ebp, dword ptr [rax + 4]|add r12, 0x20|mov rdi, rbx|xor edx, edx|"
             "mov rcx, r12|mov r8, r15|mov r9, r14|call 0x4206f70", "reset and size")
    sequence(c, 0x4206f7e, "mov r15, r9|mov rbx, rdx|mov r12, rsi|mov r14, rdi", "size inputs")
    sequence(c, 0x4207031, "mov rdi, qword ptr [r15 + 0x18]|test rdi, rdi|setne al|"
             "cmp rbx, r12|setne cl|test cl, al|je 0x4207066|mov eax, dword ptr [r15 + 0x10]|"
             "mov dword ptr [rsp + 0x20], eax|movups xmm0, xmmword ptr [r15]|"
             "movaps xmmword ptr [rsp + 0x10], xmm0|lea rsi, [rsp + 0x10]|"
             "mov rdx, r14|mov rcx, rbx|call 0x4483500", "size peer")
    sequence(c, 0x4201f84, "mov rdi, qword ptr [r14 + 0x18]|test rdi, rdi|je 0x4201fc0|"
             "mov eax, dword ptr [r14 + 0x10]|mov dword ptr [rsp + 0xd0], eax|"
             "movups xmm0, xmmword ptr [r14]|movaps xmmword ptr [rsp + 0xc0], xmm0|"
             "test r13d, r13d|je 0x4201fae|cmp r13d, ebp|je 0x4201fc0|"
             "lea rsi, [rsp + 0xc0]|mov rdx, rbx|mov ecx, ebp|call 0x44831a0", "L1 gate")
    sequence(c, 0x44831ae, "mov ebp, ecx|mov r15, rdx|mov qword ptr [rsp + 0x20], rdx|"
             "call 0x4717860", "user lookup")
    sequence(c, 0x44831e0, "cmp r15, qword ptr [r12 + 0x40]|jne 0x448341b|"
             "mov r14d, dword ptr [r12 + 0x30]|cmp r14d, ebp|jne 0x448324e", "singleton")
    sequence(c, 0x4201ed7, "lea rdx, [rsp + 0x38]|call 0x3708e80", "direct insert")
    sequence(c, 0x4201fe6, "movups xmm0, xmmword ptr [rsp + 0x38]", "ring input")
    sequence(c, 0x4202007, "movups xmmword ptr [rsp + 0x80], xmm0", "ring value")
    sequence(c, 0x420203d, "lea rdx, [rsp + 0x78]|mov rdi, rbp|mov rsi, r13|call 0x4546900",
             "ring insert")

    # Enumerate complete return paths and reject alternate definitions on
    # the slice. A call preserves SysV nonvolatile registers. No instruction
    # between the two +4 reads writes that field (the stores are disjoint).
    sequence(c, 0x4201e07, "mov rax, qword ptr [rsp + 0x10]|test rax, rax|je 0x4201f03|"
             "mov rcx, qword ptr [rsp + 0x20]|shl rcx, 6|add rax, rcx|jmp 0x4201f3a",
             "present direct")
    sequence(c, 0x4201f2b, "sub rax, rsi|lea rax, [rax + rax*8]|lea rax, [rcx + rax*8]|"
             "add rax, 8", "present ring")
    sequence(c, 0x4201eee, "test rax, rax|je 0x4202095|shl r13, 6|add rax, r13|"
             "jmp 0x420207e", "insert direct")
    sequence(c, 0x4202068, "sub r13, rcx|lea rcx, [r13*8]|add rcx, r13|"
             "lea rax, [rax + rcx*8]|add rax, 8", "insert ring")
    groups = {}
    for path in paths:
        def writes(*regs):
            return [a for a in path if set(regs).intersection(map(c[a].reg_name, c[a].regs_access()[1]))]
        for reg, definition in (("r14", 0x4201de1), ("rbx", 0x4201dea)):
            check(writes(reg, "r14d" if reg == "r14" else "ebx") == [definition, next(a for a in path if
                  c[a].mnemonic == "pop" and c[a].op_str == reg)], "saved args")
        check(0x4201f7f in path and 0x4201f6a in path, "size dominates return")
        fresh = 0x4201e31 in path
        check(writes("r13d") == [0x4202082 if fresh else 0x4201f3e], "old definition")
        pivot = 0x4202082 if fresh else 0x4201f3e
        check(not any(pivot < a < 0x4201fc0 for a in writes("r13")), "old live range")
        check((0x420207e in path) == fresh and (0x4201f3a in path) != fresh, "row join")
        if fresh:
            check(0x4201e7c in path and ((0x4201edc in path) ^ (0x4202048 in path)),
                  "insertion")
            route = "insert-ring" if 0x4202048 in path else (
                "insert-direct" if 0x4201ef7 in path else "insert-fallback")
        else:
            route = "present-direct" if 0x4201e15 in path else "present-ring"
        # Insertion defines old=0, so fallthrough to cmp is impossible.
        # Existing loads see the same word, so cmp cannot fall through.
        compared = 0x4201fa9 in path
        called = 0x4201fbb in path
        if compared and (fresh or called):
            continue
        has_map = 0x4201f8d in path
        old = "zero" if fresh or (has_map and not compared) else ("nonzero" if compared else "*")
        check(called == (has_map and old == "zero"), "dispatch")
        groups.setdefault(route, []).append((has_map, old, called, 0x4201f4a in path))
    check(len(paths) == 40 and len(groups) == 5, "route count")
    for route, rows in groups.items():
        check(len(rows) == (4 if route.startswith("insert") else 6), "guard count")
    return count, len(paths), groups


def compare(body):
    rec = json.loads((PREV / "records.json").read_text())["records"][0]
    src = (PREV / "bodies.bin").read_bytes()
    check(digest(src) == rec["source_body_sha256"] and len(src) == len(body), "source")
    fields = {r["offset"] + j for r in rec["relocations"] for j in range(r["width"])}
    delta = {i for i, (a, b) in enumerate(zip(src, body)) if a != b}
    check(len(fields) == 52 and len(delta) == 46 and delta <= fields, "registered delta")
    print("prior L1 object raw equal", len(src)-len(delta), "of", len(src),
          "outside relocation differences", len(delta-fields))
    print("raw differing offsets", " ".join(f"{i:x}" for i in sorted(delta)))


if __name__ == "__main__":
    raw = bodies()
    compare(raw[UPDATE])
    count, paths, groups = proof(raw)
    print("reset instructions", count, "return paths", paths,
          "after leverage constraints", sum(map(len, groups.values())))
    for route, rows in sorted(groups.items()):
        print(route, "guard paths", len(rows), "L1 paths", sum(row[2] for row in rows))
    print("outer 4476ae3 -> reset 4201f7f -> size peer 4207061 (conditional); "
          "reset 4201fbb -> L1 (conditional)")
    for base, address, bit, label in [
        (OUTER, 0x4476ac3, 8, "outer tuple"),
        (RESET, 0x4202084, 1, "insert sentinel"),
        (RESET, 0x4201f41, 4, "reset and size"),
        (SIZE, 0x4207043, 1, "size peer"),
        (RESET, 0x4201fac, 1, "L1 gate"),
    ]:
        damaged = bytearray(raw[base])
        damaged[address-base] ^= bit
        try:
            proof({**raw, base: damaged})
        except ValueError as e:
            if str(e) != label:
                raise
            print(f"rejected {address:#x} xor {bit:#x}", label)
        else:
            raise AssertionError(label)
