"""Static comparison of the boxed wire error payload, no captured execution."""
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "wire-std-link"))
from replay_std import c, setup, original, section, slot

START = 0x5ca6200
BASE = 0x64df480
EDGES = [(START+19, BASE, 0x6355830), (START+59, BASE+16, 0x141e251)]


def build(out):
    subprocess.run(c.RUST + ["--edition=2024", "--crate-type=lib", "--emit=obj", "-O",
                   "-Cforce-frame-pointers=yes", "-Cpanic=abort", HERE/"take.rs"],
                   cwd=out, check=True)
    subprocess.run([c.LLD, "-flavor", "gnu", "-pie", "--no-relax", "-e", "take_box",
                    "-T", HERE/"take.ld", "take.o", "-o", "probe"], cwd=out, check=True)
    return [(out/f).read_bytes() for f in ("take.o", "probe")]


def check(t, ends, obj, g):
    assert ends[START] == START+65
    assert c.rows(t, 0x64c31a8, 0x64c31b0) == {0x64c31a8: (8, START)}
    print("StaticStrPayload RELATIVE 0x64c31a8 ->", hex(START))
    want = original(t, START, 65)
    a, body = section(g, ".take")
    assert a == START and len(body) == 65
    print("target", want.hex(), "object", section(obj, ".text.take_box")[1].hex(),
          "linked", body.hex())
    diff = [i for i in range(65) if body[i] != want[i]]
    assert diff == [61]
    print("raw 64/65 differing offsets", diff)
    rel = c.rows(t, BASE, BASE+24)
    got = c.rows(g, BASE, BASE+16)
    for site, expected, addr in EDGES:
        actual = slot(g, site)
        assert slot(t, site) == expected and got[actual] == rel[expected] == (8, addr)
        assert rel[BASE+8] != got[actual]
        print("call linked-slot target-slot destination", *map(hex, (site, actual, expected, addr)))
    assert rel[BASE+8] == (8, 0x160bee0)
    assert body[37:40].hex() == "488d15" and START+44+int.from_bytes(
        body[40:44], "little", signed=True) == 0x64c3e20
    for name, va, n in [(".id", 0x4503e0, 16), (".any", 0x64c3e20, 32)]:
        assert section(g, name) == (va, original(t, va, n))
        print(name, hex(va), original(t, va, n).hex())
    for image in (t, g):
        assert c.rows(image, 0x64c3e20, 0x64c3e40) == {0x64c3e38: (8, 0x5ca55f0)}
    start, linked = section(g, ".typeid")
    assert start == 0x5ca55f0 and ends[start]-start == 14 and len(linked) == 19
    print("typeid linked", linked.hex(), "target", original(t, start, 14).hex())
    # A displacement-only comparison must still reject changed layout or null behavior.
    def equivalent(code, rows):
        return (code[:61] == want[:61] and
                rows.get(START+65+int.from_bytes(code[61:], "little", signed=True)) == rel[BASE+16])
    assert equivalent(body, got)
    for off in (15, 28, 50, 55, 61):
        changed = bytearray(body)
        changed[off] ^= 1
        assert not equivalent(changed, got)
    assert not equivalent(body, got | {BASE+8: rel[BASE+8]})
    print("rejected size, null branch, failure args, bad displacement and wrong addend")


if __name__ == "__main__":
    target, extents = setup()
    with tempfile.TemporaryDirectory(dir=c.ROOT/"work") as tmp:
        images = build(Path(tmp))
        assert images == build(Path(tmp))
        print("repeat object and PIE", *map(c.sha, images))
        check(target, extents, *images)
