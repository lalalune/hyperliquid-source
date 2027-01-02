"""Static comparison of the two-map conversion and its arithmetic callees."""
import itertools
from pathlib import Path
import runpy
import vault_amount_helper115 as v

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parent / "returning-total/replay.py"))
builds = runpy.run_path(str(here.parent / "amount-stores/replay.py"))
builds["builds"].__globals__["here"] = here
DIV = 0x63efec0
SLOT = 0x64dfaf8
if not (base["rel"][SLOT][:2] == (8, DIV)):
    raise AssertionError()
print(hex(SLOT), base["rel"][SLOT])
for start, end in [(v.EXTRA, 0x3694ba9), (0x4556410, 0x4556544),
                   (0x455b7b0, 0x455b8cc), (DIV, 0x63eff7e)]:
    base["window"](start, end, start, end)
base["window"](v.FEE, 0x44a97af, 0x44a9671, 0x44a969b)
image = v.load_image()


def connect(m):
    m.real |= {v.EXTRA, 0x4556410, 0x455b7b0, DIV}
    m.memory.statics[SLOT] = DIV


def store(mem, at, data, shape, size, lane, value, key=8):
    tree = shape < 2
    header = [v.NICHE, data, 0, 7] if tree else [9, data, 6, 7]
    for i, word in enumerate(header):
        mem.write(at+8*i, 8, word)
    if tree:
        mem.write(data+11*size+8+90, 2, 7)
    for i in range(7):
        if tree:
            pos = data+size*i
            k = data+11*size+8+8*i
        else:
            k = data+(8+size)*((6+i) % 9)
            pos = k+8
        mem.write(k, 8, 2*i+shape % 2)
        for j in range(size//8):
            mem.write(pos+8*j, 8, (value if 2*i == key else 101) if j == lane else 13)


def compare(m, cases):
    connect(m)
    mem = m.memory
    out = v.HEAP_BASE
    u, f = out+32, out+64
    for a, b, x, y, up in cases:
        mem.reset(8192)
        store(mem, u, out+512, a, 32, 1 if up else 3, x)
        store(mem, f, out+2048, b, 176, 11 if up else 15, y)
        before = mem.heap[16:]
        if not (m.run(v.EXTRA, {v.RDI: out, v.RSI: u, v.RDX: 8, v.RCX: up, v.R8: f}) == out):
            raise AssertionError()
        if not (before == mem.heap[16:]):
            raise AssertionError()
        tag = mem.read(out, 1)
        yield f"{tag} {mem.read(out+1, 1) if tag else mem.read(out+8, 8)}"


if __name__ == "__main__":
    scale = 10**14
    words = [0, 1, 2, scale-1, scale, scale+1, 2**63, 2**64-1]
    cases = list(itertools.product(range(4), range(4), words, words, range(2)))
    m = v.Machine(image)
    expected = list(compare(m, cases))
    if not ({v.EXTRA, DIV, 0x4556410, 0x455b7b0, 0x3694b75, 0x3694a0f, 0x3694aff} <= m.seen):
        raise AssertionError()
    print("seen", len(m.seen), "missing", expected.count("1 9"), "overflow", expected.count("1 3"))
    for i in [0, 7, 63, 112, 126, 128, 512, 1407]:
        print(cases[i], expected[i])
    for at, val in [(0x3694a3f, 0x50), (0x3694b4c, 0x75), (0x3694a13, 3)]:
        bad = v.Machine(image, {at: val})
        changes = sum(a != b for a, b in zip(expected, compare(bad, cases)))
        print(hex(at), val, changes)
        if not (changes):
            raise AssertionError()
    builds["builds"](base["src"], [" ".join(map(str, c))+"\n" for c in cases], expected)
