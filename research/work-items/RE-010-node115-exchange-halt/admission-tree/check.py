"""Follow the actual alloc calls from resume and reconstruct both ordered sets."""
from collections import Counter
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
parent = here.parent/"admission-resume"
p = runpy.run_path(str(parent/"check.py"))
d, x, o, ctx, replay = (p[k] for k in ("d", "x", "o", "ctx", "replay"))
line, = [l for l in ctx["rel"].splitlines() if l.startswith("00000000064df568 ")]
assert "GLOB_DAT" in line and "memmove@" in line
print(line)
helpers = (0x243fb20, 0x1d5e4a0, 0x1d4c230, 0x1cc9c80, 0x1cbc1b0, 0x1cc3340)
for va in helpers:
    raw, _ = o.body(va)
    print(hex(va), hex(d.fdes[va]), raw.hex())
keys = list(range(6))+list(range(10000,10006))
stats = Counter()
visited = set()


def tree(m, held):
    mem = m.memory
    m.real.update(helpers)
    del m.calls[0x243fb20]
    mode = mem.read(ctx["action"]+8, 8)-mem.read(ctx["action"]+24, 8)
    freed = []
    extras = [20000, 20001] if mode in (2, 3) else []
    initial = ([] if mode == 5 else keys[1:] if mode == 4 else keys)+extras
    split = 5 if mode in (0, 2) else len(initial)-6
    roots = [d.out+0x1a00, d.out+0x1d00]

    def node(addr, values, parent=0, index=0):
        mem.write(addr, 8, parent)
        mem.put_bytes(addr+0x60, struct.pack("<HH", index, len(values)))
        for i, key in enumerate(values):
            mem.write(addr+8+8*i, 8, key)

    for i, root in enumerate(roots):
        header = d.rows+0x510*i+0x4c8
        height = int(len(initial)>11)
        mem.put_bytes(header, struct.pack("<QQQ", root if initial else 0, height, len(initial)))
        if height:
            node(root, [initial[split]])
            for j, values in enumerate((initial[:split], initial[split+1:])):
                child = root+0x100*(j+1)
                node(child, values, root, j)
                mem.write(root+0x68+8*j, 8, child)
        elif initial:
            node(root, initial)

    def copy(cpu):
        r = cpu.regs
        dst, src, n = r[x.RDI], r[x.RSI], r[x.RDX]
        assert n <= 88 and n%8 == 0
        if n:
            mem.copy(dst, src, n)
        r[x.RAX] = dst

    def release(cpu):
        r = cpu.regs
        freed.append((r[x.RDI], r[x.RSI], r[x.RDX]))

    mem.statics[0x64df568] = 0x64df568
    m.slots.update({0x64df568: copy, 0x64df508: copy, 0x635de30: release})

    def read(addr, height, parent=0, index=0):
        assert mem.read(addr, 8) == parent
        if parent:
            assert mem.read(addr+0x60, 2) == index
        count = mem.read(addr+0x62, 2)
        assert (5 if parent else 1) <= count <= 11
        result = []
        for j in range(count+1):
            if height:
                result += read(mem.read(addr+0x68+8*j, 8), height-1, addr, j)
            if j < count:
                result.append(mem.read(addr+8+8*j, 8))
        return result

    def finish():
        visited.update(m.cache)
        if freed:
            assert freed[0] == (ctx["copy"], 8, 0)
            assert freed[-1] == (ctx["name"], mem.read(ctx["action"]+8, 8), 0)
            stats["name releases"] += 1
        for i, root in enumerate(roots):
            header = d.rows+0x510*i+0x4c8
            ptr, height, count = struct.unpack("<QQQ", mem.bytes_at(header, 24))
            assert height in (0, 1)
            actual = read(ptr, height) if ptr else []
            assert count == len(actual) and actual == sorted(set(actual))
            assert set(actual) <= set(initial) and set(extras) <= set(actual)
            if ptr != root and ptr:
                assert ptr == root+0x100 and not height
                assert freed[1:3] == [(root+0x200,104,0), (root,200,0)], freed
                stats["contract"] += 1
            if count < len(initial):
                stats[mode, i] += 1
            held[i*12:i*12+12] = bytes(k in actual for k in keys)
    return finish


cases = p["cases"]
original = list(cases)
cases[:] = [c[:5]+bytes([mode])+c[6:] for c in original if c[2] == 13 for mode in range(6)]
replay.__globals__["inputs"] = b"".join(cases)
source = p["code"].replace("row.field_4c8 = (0..6).chain(10000..10006).collect();", (here/"sets.rs").read_text(encoding="utf-8"))
expected = replay(extend=tree)
assert set(helpers) <= visited and 0x1d5e572 in visited
assert stats["name releases"] == 576 and stats["contract"] == 28
print("changes", stats)
print("cases", len(cases), o.sha(b"".join(cases)), "target", o.sha(expected))
assert p["compare"](source, "tree", expected) == expected
measure = runpy.run_path(str(here/"bodies.py"))["measure"]
measure(p, here, "direct")
probe = """fn main() {
    std::hint::black_box(check_4c8 as *const ());
    std::hint::black_box(find_char as *const ());
    std::hint::black_box(dex_ex_ch7c0_hip3_check_308 as *const ());
"""
bound = source.replace("fn main() {", probe, 1)+'fn find_char(x: &str, c: char) -> Option<usize> { x.find(c) }\n'
assert p["compare"](bound, "exposed", expected) == expected
measure(p, here, "exposed")
assert d.machine().read_code(0x243fb75, 1) == b"\x75"
bad = replay({0x243fb75: 0xeb}, tree)
print("no equality", p["different"](bad, expected))
assert p["different"](bad, expected) == 156
