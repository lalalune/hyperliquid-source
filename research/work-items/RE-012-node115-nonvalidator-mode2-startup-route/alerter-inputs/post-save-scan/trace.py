"""RE-012 #3927. Check the monitor's normal-return edges in the static #115 ELF."""
from hashlib import sha256
from pathlib import Path
from struct import pack

import capstone


def check(actual, expected):
    if actual != expected:
        raise ValueError(f"{actual} != {expected}")


elf = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(elf).hexdigest()
check(digest, "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
print("RE-012 #3927 Linux x86-64 #115", digest, "Capstone", capstone.__version__)
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
code = {}
for start, end in [(0x5A35F50, 0x5A39623), (0x5A69E60, 0x5A6A635),
                   (0x50DEE20, 0x50DF104)]:
    # .text VA - file offset = 0x1000
    body = elf[start - 4096:end - 4096]
    cursor = start
    for va, size, op, args in cs.disasm_lite(body, start):
        check(va, cursor)
        cursor += size
        code[va] = (cursor, op, args)
    check(cursor, end)
    print(f"{start:x}..{end:x}", sha256(body).hexdigest())


def frontier(start, stops):
    """Collect first stops across both successors. Reject uncut cycles."""
    reached, pending, done = set(), set(), set()

    def visit(pc):
        if pc in stops and (pc != start or pending):
            reached.add(pc)
            return
        if pc in done:
            return
        if pc in pending:
            raise ValueError(f"cycle at {pc:x}")
        pending.add(pc)
        after, op, args = code[pc]
        if op.startswith("j"):
            visit(int(args, 16))
        if op != "jmp":
            if op in ("ret", "ud2"):
                raise ValueError(f"unexpected exit at {pc:x}")
            visit(after)
        pending.remove(pc)
        done.add(pc)

    visit(start)
    return reached


# Include the competing exits so mutations cannot pass by rejoining later.
advance, match, save, report = 0x5A37A70, 0x5A381D7, 0x5A3832A, 0x5A369DC
store, rescan, step, end = 0x5A38A4E, 0x5A36A9A, 0x5A36CF0, 0x5A36EF0
last, again, floor = 0x5A36430, 0x5A360F0, 0x5A36630
stops = {advance, match, save, report, store, rescan, step, end, last, again, floor,
         0x5A36D02, 0x5A37A7D, 0x5A37CD8, 0x5A36DFD, 0x5A36EA1, 0x5A3783E,
         0x5A36C70, 0x5A36B25, 0x5A36B5B, 0x5A36CB0, 0x5A36D91, 0x5A36F09}


def verify(verbose=False):
    def paths(label, start, *expected):
        actual = frontier(start, stops)
        result = f"{label} {start:x} -> " + " ".join(f"{a:x}" for a in sorted(actual))
        if actual != set(expected):
            raise ValueError(result)
        if verbose:
            print(result)

    paths("record save failed", 0x5A37E53, floor)
    paths("record save succeeded", 0x5A36420, last)
    paths("after last store", last, again, floor)
    paths("active entry", 0x5A37A34, 0x5A37A7D, 0x5A37CD8)
    paths("active stride", advance, 0x5A37A7D, 0x5A37CD8)
    paths("active item", 0x5A37A7D, advance, match)
    paths("load error", 0x5A37B4B, advance)
    paths("hash mismatch", 0x5A37CB9, advance)
    paths("hash equal", match, save, report)
    paths("denied", report, rescan)
    paths("active save failed", 0x5A3880E, rescan)
    paths("active save succeeded", 0x5A38A1E, store)
    paths("after active store", store, rescan)
    paths("fresh lookup", rescan, 0x5A36B25, 0x5A36C70)
    paths("after collection", 0x5A36C70, 0x5A36B5B, 0x5A36CB0)
    paths("audit entry", 0x5A36CB0, 0x5A36D02, end)
    paths("audit stride", step, 0x5A36D02, end)
    paths("audit item", 0x5A36D02, 0x5A36D91)
    paths("audit exhausted", end, 0x5A36F09)
    paths("audit decision", 0x5A36D91, step, 0x5A36DFD, 0x5A36EA1)
    paths("audit load error", 0x5A36DA6, 0x5A36DFD)
    paths("audit unverified", 0x5A36E63, 0x5A36EA1)
    paths("after load diagnostic", 0x5A36DFD, step)
    paths("after flag diagnostic", 0x5A36EA1, step)
    paths("audit cleanup", 0x5A36ED0, step)

    for pc, expected in [
        (0x5A69FEF, "mov r15, qword ptr [r12 + rbx*8 - 8]"),
        (0x5A36428, "mov rcx, qword ptr [rsp + 0xe0]"),
        (0x5A38A46, "mov rcx, qword ptr [rsp + 0x420]"),
        (0x5A36430, "mov qword ptr [rcx], rax"), (0x5A38A4E, "mov qword ptr [rcx], rax"),
        (0x5A3641A, "jne 0x5a37e53"), (0x5A364FE, "jae 0x5a36630"),
        (0x5A3650A, "jbe 0x5a360f0"), (0x5A37A8E, "jb 0x5a37a70"),
        (0x5A37A67, "xor r15d, r15d"), (0x5A37A70, "add r15, 8"),
        (0x5A37A7D, "mov rax, qword ptr [r12 + r15]"), (0x5A37A77, "je 0x5a37cd8"),
        (0x5A37CB3, "je 0x5a381d7"), (0x5A38802, "test r12, r12"),
        (0x5A38808, "je 0x5a38a1e"), (0x5A36C70, "call 0x5961a30"),
        (0x5A36CC8, "je 0x5a36ef0"), (0x5A36CDE, "xor ebp, ebp"),
        (0x5A36CF0, "add rbp, 8"), (0x5A36CFC, "je 0x5a36ef0"),
        (0x5A36D02, "mov r13, qword ptr [rdi + rbp]"), (0x5A36D91, "call 0x50dcaa0"),
        (0x5A36D96, "movzx eax, byte ptr [rsp + 0x2ed]"), (0x5A36D9E, "cmp al, 2"),
        (0x5A36E50, "mov ecx, eax"), (0x5A36E52, "xor cl, 1"),
        (0x5A36E55, "cmp al, byte ptr [rsp + 0x2ec]"), (0x5A36E5C, "sete al"),
        (0x5A36E5F, "test al, cl"), (0x5A36DA0, "jne 0x5a36e50"), (0x5A36E61, "je 0x5a36ed0"),
    ]:
        check(" ".join(code[pc][1:]), expected)


verify(True)


def redirect(pc, target):
    """Change just the rel32 displacement of a decoded near branch."""
    after, op, _ = code[pc]
    check((op, after - pc) in {("je", 6), ("jmp", 5)}, True)
    return elf[pc - 4096:after - 4096 - 4] + pack("<i", target - after)


# Re-decode one altered instruction in memory, retaining the original boundaries.
for label, pc, raw in [
    ("take first slot at startup", 0x5A69FEF, bytes.fromhex("4d8b7c2400")),
    ("keep looking on equal hash", 0x5A37CB3, redirect(0x5A37CB3, advance)),
    ("continue after denial", 0x5A38230, redirect(0x5A38230, advance)),
    ("retry next hash on save failure", 0x5A38946, redirect(0x5A38946, advance)),
    ("publish on failure", 0x5A38935, redirect(0x5A38935, store)),
    ("overwrite last on active success", 0x5A38A46, bytes.fromhex("488b8c24e0000000")),
    ("skip audit on success", 0x5A38A51, redirect(0x5A38A51, 0x5A3783E)),
    ("skip alternate indices", 0x5A36CF0, bytes.fromhex("4883c510")),
    ("stop after first audit item", 0x5A36EEB, redirect(0x5A36EEB, end)),
    ("invert verification predicate", 0x5A36E61, bytes.fromhex("756d")),
    ("continue after record save failure", 0x5A3802C, redirect(0x5A3802C, again)),
]:
    original = code[pc]
    [(addr, size, op, args)] = cs.disasm_lite(raw, pc)
    check(addr + size, original[0])
    code[pc] = (original[0], op, args)
    try:
        verify()
    except ValueError as error:
        print(f"rejected {label} {pc:x} {raw.hex()} {error}")
    else:
        raise AssertionError(label)
    finally:
        code[pc] = original
verify()
print("restored PASS")

# Selected ELF VAs, in bytes, for the two input fields and three traversals.
for line in """
5a69fe9 5a69fef 5a35f6d 5a35f71 5a35f91 5a35fe1 5a35feb
5a360c0 5a360c4 5a360c7 5a360ce 5a360d2 5a360d5 5a360db 5a360f0 5a360f3 5a360f7
5a36176 5a36184 5a3619b 5a361b0 5a361be 5a36371 5a36379 5a363c1 5a36401 5a36408
50df011 50df017 50df01a 50df02b 50df03e 50df047
5a36417 5a3641a 5a36420 5a36428 5a36430 5a364ee 5a364f3 5a364fe 5a36504 5a36507 5a3650a
5a37ea3 5a37f52 5a37fcf 5a37fd7 5a38018 5a3802c 5a3663c 5a36641
5a3812e 5a38194 5a381a1 5a381a9 5a381b1 5a37a47 5a37a5f 5a37a67 5a37a6a 5a37a70
5a37a74 5a37a77 5a37a7d 5a37a81 5a37a89 5a37a8e 5a37b36 5a37b45 5a37c46
5a37cad 5a37cb3 5a37cc0 5a37cd3 5a381db 5a38227 5a38230 5a3832a 5a389fa
5a387e5 5a387eb 5a38802 5a38808 5a38917 5a38935 5a38946 5a38a3e 5a38a46 5a38a4e 5a38a51
5a36a9a 5a36aa2 5a36ac6 5a36ad6 5a36adb 5a36b09 5a36b1f 5a36b55 5a36c0d 5a36c14
5a36c70 5a36c79 5a36c7e 5a36c83 5a36c88 5a36cb5 5a36cc8 5a36cd6 5a36cde 5a36ce8
5a36cf0 5a36cf4 5a36cf7 5a36cfc 5a36d02 5a36d06 5a36d14 5a36d4f 5a36d8a 5a36d91
5a36d96 5a36d9e 5a36da0 5a36dd9 5a36def 5a36df7 5a36dfd 5a36e39 5a36e47
5a36e50 5a36e52 5a36e55 5a36e5c 5a36e5f 5a36e61 5a36e7b 5a36e8e 5a36e96 5a36ea1
5a36ed8 5a36eeb 5a36f09 5a36f1d 5a38afb 5a38b05 5a38b11 5a372d2 5a37306 5a3730c
5a3782e 5a3783e 5a37860 5a37890 5a3789f
""".split():
    pc = int(line, 16)
    after, op, args = code[pc]
    print(line, elf[pc - 4096:after - 4096].hex(), op, args)
for va in (0x43BEC9, 0x439F00, 0x4442A3, 0x4415D9, 0x43F63F, 0x44CC5B):
    print(f"{va:x}", elf[va:elf.index(b"\0", va) + 1])
print("93ae93", elf[0x93AE93:0x93AE98])
