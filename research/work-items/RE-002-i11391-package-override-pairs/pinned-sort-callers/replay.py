"""Static xrefs and normal paths from the pinned sort helpers to release loops."""
import bisect
from collections import Counter, deque
from pathlib import Path
import platform
import re
import runpy
import struct

import capstone

if not __debug__:
    raise RuntimeError("Enable assertions")
p = runpy.run_path("research/work-items/RE-002-i11391-package-override-pairs/pinned-pair-sort/replay.py")
node = Path("artifacts/node/115/hl-node")
b = node.read_bytes()
assert p["digest"](b) == p["SHA"]
print("Linux x86-64 #115", p["SHA"], platform.python_version(), capstone.__version__)
targets = {a: (i, j) for i, row in enumerate(p["ROWS"]) for j, a in enumerate(row)}
frames = {}
for line in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]:
    a, e, _, sec, fde, *_ = line.split()
    if sec == ".text":
        frames[int(a, 16)] = int(e, 16), fde
starts = sorted(frames)
groups = {}
text = next(line.split() for line in p["run"]("readelf", "-SW", node).splitlines()
            if " .text " in line)
va, off, size = (int(x, 16) for x in text[3:6])
assert (va, off, size) == (0x1419300, 0x1418300, 83719936)
bias = va - off
for match in re.compile(b"[\xe8\xe9]").finditer(b, off, off + size - 4):
    i = match.start()
    a = i + bias
    dst = a + 5 + struct.unpack_from("<i", b, i+1)[0]
    if dst in targets:
        f = starts[bisect.bisect_right(starts, a)-1]
        groups.setdefault(f, []).append((a, dst))

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def release(ins):
    for j, (a, n, op, arg) in enumerate(ins):
        if op != "jne" or not arg.startswith("0x"):
            continue
        for count in (5, 7):
            block = ins[j+1-count:j+1]
            if len(block) != count or block[0][0] != int(arg, 16):
                continue
            seq = [(m, s) for _, _, m, s in block]
            reg = seq[-3][1].split(",")[0]
            if seq[-3] != ("add", reg + ", 0x10") or seq[-2][0] != "cmp":
                continue
            if not seq[-2][1].endswith(", " + reg):
                continue
            load = ("mov", f"rdi, qword ptr [{reg}]")
            call = ("call", f"qword ptr [{reg} + 8]")
            if count == 5 and seq[:2] != [load, call]:
                continue
            if count == 7:
                save = seq[3][1].split(", ")[-1]
                if reg != "rax" or save not in ("r14", "r15"):
                    continue
                if sorted(seq[:2]) != sorted([load, ("mov", save + ", rax")]):
                    continue
                if seq[2:4] != [call, ("mov", "rax, " + save)]:
                    continue
            yield block


def path(code, start, ends):
    queue = deque([(start, [])])
    seen = set()
    while queue:
        a, branches = queue.popleft()
        if a in ends:
            return a, branches
        if a in seen or a not in code:
            continue
        seen.add(a)
        n, m, s = code[a]
        if m.startswith("j"):
            branches = branches + [hex(a)]
            if s.startswith("0x"):
                queue.append((int(s, 16), branches))
        if m not in ("jmp", "ret", "int3", "ud2", "hlt"):
            queue.append((a+n, branches))
    raise AssertionError(hex(start))


counts = Counter()
sources = {}
internal = 0
for f, edges in groups.items():
    end, fde = frames[f]
    data = b[f-bias:end-bias]
    ins = list(md.disasm_lite(data, f))
    code = {a: (n, m, s) for a, n, m, s in ins}
    print("frame", hex(f), hex(end), fde, p["digest"](data))
    assert all(code[a] == (5, "call", hex(d)) for a, d in edges)
    if f in targets:
        internal += len(edges)
        heap, _, loop = p["ROWS"][targets[f][0]]
        assert f == loop and [d for a, d in edges] == [loop, heap, heap]
        continue
    blocks = list(release(ins))
    ends = {block[0][0] for block in blocks}
    assert len({targets[d][0] for a, d in edges}) == 1
    assert Counter(targets[d][1] for a, d in edges) == {2: len(ends), 1: 2*len(ends)}
    for block in blocks:
        a = block[0][0]
        raw = b[a-bias:block[-1][0]+block[-1][1]-bias]
        print("release", hex(a), raw.hex(), *(" ".join(x[2:]) for x in block))
        assert not list(release(list(md.disasm_lite(raw[:-1], a))))
        bad = bytearray(raw)
        bad[-1] ^= 1
        assert not list(release(list(md.disasm_lite(bad, a))))
    for a, d in edges:
        raw = b[a-bias:a+5-bias]
        assert raw == b"\xe8" + struct.pack("<i", d-a-5)
        assert a+5+(struct.unpack("<i", raw[1:])[0] ^ 1) not in targets
        dest, branches = path(code, a+5, ends)
        counts[dest] += 1
        sources.setdefault(dest, Counter())[targets[d]] += 1
        print("edge", hex(a), raw.hex(), hex(d), "release", hex(dest), "via", *branches)
print("frames", len(groups), "release loops", len(counts), "incoming", Counter(counts.values()))
assert len(groups) == 32 and len(counts) == 24 and set(counts.values()) == {3}

per_group = Counter()
for kinds in sources.values():
    group, = {i for i, _ in kinds}
    assert kinds == {(group, 2): 1, (group, 1): 2}
    per_group[group] += 1
assert internal == 27
assert [per_group[i] for i in range(9)] == [3, 2, 3, 1, 1, 7, 5, 1, 1]
print("internal", internal, "external", sum(counts.values()), "sites", sorted(per_group.items()))
