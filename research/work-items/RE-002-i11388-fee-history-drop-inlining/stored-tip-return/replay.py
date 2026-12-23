"""MIT. RE-002 #11388. Static normal returns and poll range projection."""
from collections import defaultdict
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import subprocess
import tempfile

from capstone import CS_GRP_JUMP, CS_OP_IMM, CS_OP_MEM, CS_AC_WRITE

assert __debug__
here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()) as log:
    flow = runpy.run_path(str(here.parent / "poll-tag-flow/replay.py"))
print(*log.getvalue().splitlines()[:2], sep="\n")
p = flow["prior"]
poll, check, show, reject = (p[k] for k in ("poll", "check", "show", "reject"))
wrapper = p["frame"](0x116b8ac, 0x2a21c70, 0x94d, 0x250868)
reader = p["frame"](0x116cd50, 0x2a3eb60, 0x512, 0x25219c)


def graph(body, ret):
    edges = defaultdict(set)
    assert [a for a, i in body.items() if i.mnemonic == "ret"] == [ret]
    for a, i in body.items():
        if i.group(CS_GRP_JUMP):
            op = i.operands[0]
            assert op.type == CS_OP_IMM and op.imm in body
            edges[op.imm].add(a)
        if i.mnemonic not in ("jmp", "ret", "ud2", "int3"):
            edges[a+i.size].add(a)
    succ = defaultdict(set)
    for dst, sources in edges.items():
        for src in sources:
            succ[src].add(dst)
    live, stack = set(), [min(body)]
    while stack:
        a = stack.pop()
        if a not in live:
            live.add(a)
            stack.extend(succ[a])
    assert ret in live
    return {a: edges[a] & live for a in live}


def defines(i, key):
    if isinstance(key, int):
        for op in i.operands:
            if op.type == CS_OP_MEM and op.access & CS_AC_WRITE:
                m = op.mem
                if i.reg_name(m.base) == "rsp" and not m.index:
                    if m.disp < key+8 and m.disp+op.size > key:
                        return True
        return False
    if i.mnemonic == "call" and key in ("rax", "rdi", "rsi"):
        return True
    names = {"rax": ("rax", "eax", "ax", "ah", "al"), "rbx": ("rbx", "ebx", "bx", "bh", "bl"),
             "rdi": ("rdi", "edi", "di", "dil"), "rsi": ("rsi", "esi", "si", "sil")}
    return any(i.reg_name(r) in names.get(key, (key, key+"d", key+"w", key+"b"))
               for r in i.regs_access()[1])


def trace(body, edges, use, key, *expected):
    pending, seen, sources = [use], set(), set()
    while pending:
        a = pending.pop()
        if a in seen:
            continue
        seen.add(a)
        assert edges[a], hex(a)
        for prev in edges[a]:
            if defines(body[prev], key):
                sources.add(prev)
            else:
                pending.append(prev)
    print(hex(use), key, "<-", *map(hex, sorted(sources)))
    assert sources == set(expected), (hex(use), key, list(map(hex, sources)))


w = graph(wrapper, 0x2a224a2)
r = graph(reader, 0x2a3ef86)
for body, spans in [(reader, [(0x2a3eb6e, 0x2a3eb7b), (0x2a3ec21, 0x2a3ec60),
                             (0x2a3eca6, 0x2a3ecbb), (0x2a3ed1f, 0x2a3ed49),
                             (0x2a3edfe, 0x2a3ee23), (0x2a3ef75, 0x2a3ef87)]),
                    (wrapper, [(0x2a21c70, 0x2a21c96), (0x2a21d18, 0x2a21d37),
                               (0x2a21d70, 0x2a21d8d), (0x2a22453, 0x2a224a3)]),
                    (poll, [(0x2a1fec5, 0x2a1ff06), (0x2a200b4, 0x2a200e1)])]:
    for lo, hi in spans:
        show(body, lo, hi)
trace(reader, r, 0x2a3ef75, "r14", 0x2a3ec3d, 0x2a3edfe)
trace(reader, r, 0x2a3edfe, 0x50, 0x2a3ed2d)
trace(reader, r, 0x2a3ed2d, "rax", 0x2a3ed26)
for a in [0x2a3ec36, 0x2a3ed1f]:
    trace(reader, r, a, "rbx", 0x2a3eb71)
    trace(reader, r, a+7, "rax", a)
    check(reader, a, "mov rax, qword ptr [rbx + 0xb00]")
    check(reader, a+7, "mov "+("r14" if a == 0x2a3ec36 else "rax")+", qword ptr [rax + 0x39d8]")
trace(reader, r, 0x2a3ef86, "rax", 0x2a3ef75)
trace(wrapper, w, 0x2a22483, "rax", 0x2a21d2d, 0x2a22478)
trace(wrapper, w, 0x2a22478, "r14", 0x2a22468)
trace(wrapper, w, 0x2a22468, "rax", 0x2a22463)
trace(wrapper, w, 0x2a22483, "rbx", 0x2a21c81, 0x2a2247b)
trace(wrapper, w, 0x2a2247b, 0xf8, 0x2a21d85)
trace(wrapper, w, 0x2a21d85, "rbx", 0x2a21c81)
trace(wrapper, w, 0x2a22460, "rbx", 0x2a21e3e, 0x2a21eb6, 0x2a22453)
trace(wrapper, w, 0x2a21d2d, "rdi", 0x2a21c8b, 0x2a21d1f)
for a in (0x2a21e3e, 0x2a21eb6, 0x2a22453):
    trace(wrapper, w, a, 0x78, 0x2a21d80)
    check(wrapper, a, "mov rbx, qword ptr [rsp + 0x78]")
    show(wrapper, a, a+1)
trace(wrapper, w, 0x2a21d80, "rdi", 0x2a21c8b, 0x2a21d4d)
trace(wrapper, w, 0x2a21d4d, "r14", 0x2a21d41)
show(wrapper, 0x2a21d37, 0x2a21d59)
for body, facts in [(reader, {
        0x2a3eb71: "mov rbx, rdi", 0x2a3ed2d: "mov qword ptr [rsp + 0x50], rax",
        0x2a3edfe: "mov r14, qword ptr [rsp + 0x50]", 0x2a3ef75: "mov rax, r14"}),
        (wrapper, {
        0x2a21c81: "mov rbx, rdi", 0x2a21c84: "mov r13, qword ptr [rsi + 0x3d8]",
        0x2a21c8b: "lea rdi, [r13 + 0x10]", 0x2a21d41: "mov r14, rdi",
        0x2a21d4d: "mov rdi, r14", 0x2a21d80: "mov qword ptr [rsp + 0x78], rdi",
        0x2a21d85: "mov qword ptr [rsp + 0xf8], rbx", 0x2a21d2d: "call 0x2a3eb60",
        0x2a22460: "mov rdi, rbx", 0x2a22463: "call 0x2a3eb60",
        0x2a22468: "mov r14, rax", 0x2a22478: "mov rax, r14",
        0x2a2247b: "mov rbx, qword ptr [rsp + 0xf8]",
        0x2a22483: "mov qword ptr [rbx + 8], rax", 0x2a22487: "mov qword ptr [rbx], 3"}),
        (poll, {
        0x2a1fec8: "lea rdi, [rsp + 0xb0]", 0x2a1fed0: "call 0x2a21c70",
        0x2a1fed5: "mov rbx, qword ptr [rsp + 0xb0]", 0x2a1fedd: "mov rbp, qword ptr [rsp + 0xb8]",
        0x2a1fee5: "cmp rbx, 3", 0x2a1fee9: "jne 0x2a202b9", 0x2a1fef2: "mov r12, rbp",
        0x2a200c1: "mov rax, qword ptr [r13 + 0x90]", 0x2a200c8: "cmp r12, rax",
        0x2a200cb: "jae 0x2a200d7", 0x2a200cd: "mov qword ptr [r13 + 0x90], r12",
        0x2a200d4: "mov rax, r12", 0x2a200d7: "sub r12, rax",
        0x2a200da: "mov qword ptr [r13 + 0xc0], r12"})]:
    for a, fact in facts.items():
        check(body, a, fact)
for a in (0x2a22483, 0x2a22487):
    assert a in w
    # Removing the store must disconnect the sole return from the entry.
    pending, seen = [0x2a224a2], {a}
    while pending:
        v = pending.pop()
        if v not in seen:
            seen.add(v)
            pending.extend(w[v])
    assert min(wrapper) not in seen
trace(wrapper, w, 0x2a21d41, "rdi", 0x2a21c8b)
trace(wrapper, w, 0x2a22463, "rdi", 0x2a22460)
check(poll, 0x2a1fefd, "inc r12")
check(poll, 0x2a1ff00, "jne 0x2a200b4")
limit = 1 << 64


def project(tip, count, ins):
    pair = [wrapper[0x2a22487].operands[1].imm, tip]
    r12 = (pair[1]+1) % limit
    if r12 == 0:
        return f"{pair[0]} {tip} wrap"
    rax = count
    branch = ins[0x2a200cb].mnemonic
    assert branch in ("jae", "jb")
    if (r12 >= rax) != (branch == "jae"):
        count = rax = r12
    op = ins[0x2a200d7].mnemonic
    assert op in ("sub", "add")
    r12 = (r12-rax if op == "sub" else r12+rax) % limit
    return f"{pair[0]} {tip} {r12} {count}"


values = [0, 1, 2, 4, 5, 6, 2**32-1, 2**32, 2**63-1, 2**63, limit-2, limit-1]
cases = [(a, b) for a in values for b in values]
inputs = "".join(f"{a} {b}\n" for a, b in cases)
print(subprocess.check_output(["rustc", "-Vv"], text=True))
with tempfile.TemporaryDirectory(dir="work") as tmp:
    builds = []
    for k in range(2):
        path = Path(tmp)/str(k)
        subprocess.run(["rustc", "--edition=2021", "-O", str(here/"range.rs"), "-o", path], check=True)
        builds.append(hashlib.sha256(path.read_bytes()).hexdigest())
    assert builds[0] == builds[1]
    print("two model builds", builds[0])
    lines = subprocess.check_output([str(path)], input=inputs, text=True).splitlines()
assert lines == [project(a, b, poll) for a, b in cases]
for (a, b), result in zip(cases, lines, strict=True):
    print(a, b, "=>", result)
print(len(lines), "matched, including wrap exits")


def mutate(body, a, off, mask):
    i = body[a]
    raw = i.bytes.copy()
    raw[off] ^= mask
    changed, = p["decoder"].disasm(bytes(raw), a)
    print(hex(a), raw.hex(), changed.mnemonic, changed.op_str)
    return {**body, a: changed}


for body, a, off in [(reader, 0x2a3ec3d, 3), (reader, 0x2a3ed26, 3),
                     (wrapper, 0x2a22483, -1), (wrapper, 0x2a22487, -4),
                     (wrapper, 0x2a21d2d, 1), (wrapper, 0x2a22463, 1)]:
    i = body[a]
    reject(hex(a), check, mutate(body, a, off, 1), a, i.mnemonic+" "+i.op_str)
for a, off, mask in [(0x2a200cb, 0, 1), (0x2a200d7, 1, 0x28)]:
    changed = mutate(poll, a, off, mask)
    misses = sum(project(x, y, changed) != z for (x, y), z in zip(cases, lines, strict=True))
    assert misses
    print("rejected", hex(a), misses, "different")
