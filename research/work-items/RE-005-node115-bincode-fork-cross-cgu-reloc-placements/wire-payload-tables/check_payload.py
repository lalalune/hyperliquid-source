"""Static wire error payload dispatch. No target execution."""
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "wire-std-link"))
from replay_std import setup, build, link, c, section, original, slot, CALLS

TABLES = {
    ".staticstr": (0x64c3188, [0x5ca75c0, 0x5ca6200, 0x5ca61e0, 0x5ca61f0]),
    ".anystr": (0x64c3e20, [0x5ca55f0]),
}
# ELF VA, linked size, target FDE size
BODIES = {
    ".handler": (0x5c812d0, 157, 154), ".hook": (0x5c9b316, 500, 476),
    ".display": (0x5ca75c0, 19, 23), ".take": (0x5ca6200, 76, 65),
    ".get": (0x5ca61e0, 11, 11), ".asstr": (0x5ca61f0, 8, 8),
    ".typeid": (0x5ca55f0, 14, 14),
}


def compare(t, ends, g):
    print("graph", c.sha(g))
    for name, (a, m, n) in BODIES.items():
        va, body = section(g, name)
        assert va == a and len(body) == m and ends[a] == a+n
        want = original(t, a, n)
        print(name, hex(a), m, n, "linked", body.hex(), "target", want.hex())
        if m == n:
            assert body == want
    for name, (a, methods) in TABLES.items():
        va, data = section(g, name)
        assert a == va and len(data) == 24+8*len(methods)
        assert data == original(t, a, len(data))
        expected = {a+24+8*i: (8, dest) for i, dest in enumerate(methods)}
        for image in (g, t):
            assert c.rows(image, a, a+len(data)) == expected
        wrong = expected.copy()
        wrong[a+24] = (8, methods[0]+1)
        assert c.rows(g, a, a+len(data)) != wrong
        assert c.rows(t, a+8, a+8+len(data)) != {k+8:v for k,v in expected.items()}
        print(name, hex(a), data.hex(), "RELATIVE", [hex(v) for v in methods])
    tid = original(g, 0x4503e0, 16)
    assert tid == original(t, 0x4503e0, 16) != original(t, 0x4503e1, 16)
    print("type id", tid.hex())
    # Resolve actual operands in both images, including both sides of the tag test.
    for site, dest in [(0x5c81307, 0x64c31c0), (0x5c81339, 0x64c3188),
                       (0x5ca61e3, 0x64c3e20), (0x5ca55f3, 0x4503e0)]:
        ins = original(g, site, 7)
        assert ins == original(t, site, 7)
        assert site+7+int.from_bytes(ins[3:], "little", signed=True) == dest
        print(hex(site), ins.hex(), hex(dest))
    gt = c.rows(g, 0x64df000, 0x64ed000)
    tt = c.rows(t, 0x64df000, 0x64ed000)
    for site, wanted, dest in CALLS + [(s, 0x64ec640, 0x5c9b316) for s in (0x5c81312, 0x5c81344)]:
        assert slot(t, site) == wanted and gt[slot(g, site)] == tt[wanted] == (8, dest)
        if site in (0x5c81312, 0x5c81344):
            assert slot(g, site) == wanted
        print("via", *map(hex, (site, slot(g, site), wanted, dest)))
    assert original(t, 0x5c812e0, 4) == original(g, 0x5c812e0, 4) == bytes.fromhex("a8017536")
    for site, n in [(0x1680c1e, 5), (0x1680e64, 8), (0x1681e4e, 5)]:
        code = original(t, site, n)
        assert code == original(g, site, n)
        print("length", hex(site), code.hex())
    assert original(t, 0x1680e64, 8).hex() == "488d347501000000"
    for name, site, size in [(".msg", 0x1680c1e, 43), (".fmt", 0x1681e4e, 33)]:
        va, data = section(g, name)
        assert len(data) == size and data == original(t, va, size)
        ins = original(t, site, 5)
        assert ins[0] == 0xbe
        val = int.from_bytes(ins[1:], "little")
        tag = 2*val+1 if name == ".msg" else val
        assert tag & 1 and tag >> 1 == size
        print(name, data.hex(), tag, tag >> 1)
    print("33/33 method bytes, 88/88 table bytes, 5/5 table relocations, 16/16 constant")


def main():
    t, ends = setup()
    with tempfile.TemporaryDirectory(dir=c.ROOT / "work") as tmp:
        for i in range(2):
            out = Path(tmp) / str(i)
            out.mkdir()
            build(out)
            g = link(out, 0x64ec308, (HERE / "tables.ld").read_text())
            if not i:
                compare(t, ends, g)
                first = c.sha(g)
            assert c.sha(g) == first
    print("repeat build identical, shifted tables and constant rejected")


if __name__ == "__main__":
    main()
