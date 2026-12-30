"""Static #115 comparison of the allocation-failure branch from take_box."""
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"wire-std-link"))
from replay_std import c, setup, build, link, original, section, slot

BODIES = {".fail": 0x141e251, ".allocerr": 0x5c827a0, ".oom": 0x5c9af00,
          ".oomshort": 0x5c78370, ".closure": 0x5c81140, ".abort": 0x5c9b050,
          ".internal": 0x5c9fd70}
CALLS = [(0x141e25e, 0x64df6a8, 0x5c827a0), (0x5c827ad, 0x64ec700, 0x5c9af00),
         (0x5c9af14, 0x64ec5d0, 0x5c78370), (0x5c81166, 0x64e02e8, 0x5c9b050)]
CELL = 0x64fffb8


def imported(path, addr):
    with subprocess.Popen(["readelf", "-Wr", path], stdout=subprocess.PIPE, text=True) as proc:
        line, = [s.strip() for s in proc.stdout if s.startswith(f"{addr:016x} ")]
    assert proc.returncode == 0
    assert line.split()[2:] == ["R_X86_64_GLOB_DAT", "0000000000000000",
                                "abort@GLIBC_2.2.5", "+", "0"]
    print(line)


def check(t, ends, g, out):
    tr, gr = [c.rows(img, 0x64df000, 0x64ed000) for img in (t, g)]
    assert ends[0x5ca6200] == 0x5ca6241
    assert section(g, ".take")[0] == 0x5ca6200 and len(section(g, ".take")[1]) == 76
    assert original(t, 0x5ca6231, 10) == original(g, 0x5ca623c, 10) == bytes.fromhex(
        "bf08000000be10000000")
    allowed = set()
    for site, expected, dest in [(0x5ca623b, 0x64df490, 0x141e251)] + CALLS:
        actual = slot(g, site+11 if site == 0x5ca623b else site)
        assert slot(t, site) == expected and tr[expected] == gr[actual] == (8, dest)
        assert gr.get(actual+8) != tr[expected]
        print("call linked-slot target-slot destination", *map(hex, (site, actual, expected, dest)))
        allowed.update(range(site+2, site+6))
    for img in (g, t):
        for site, dest in [(0x5c78374, 0x5c81140), (0x5c9b054, 0x5c9fd70)]:
            ins = original(img, site, 5)
            assert ins[0] == 232 and site+5+int.from_bytes(ins[1:], "little", signed=True) == dest
        assert any(s["type"] == 8 and s["address"] <= CELL and
                   CELL+8 <= s["address"]+s["size"] for s in c.sections(img))
        assert not c.rows(img, CELL, CELL+8)
    for site, expected, dest in [(0x5c81140, 0x64ec698, CELL), (0x5c8114f, 0x64ec6a0, 0x5c9ad9a)]:
        def load(img):
            return site+7+int.from_bytes(original(img, site+3, 4), "little", signed=True)
        assert load(t) == expected and tr[expected] == (8, dest)
        linked_dest = CELL if dest == CELL else section(g, ".default")[0]
        assert gr[load(g)] == (8, linked_dest) and gr.get(load(g)+8) != (8, linked_dest)
        print("load site linked-slot target-slot linked-dest target-dest",
              *map(hex, (site, load(g), expected, linked_dest, dest)))
        allowed.update(range(site+3, site+7))
    assert slot(t, 0x5c9fd74) == 0x64ec518
    imported(c.ROOT/"artifacts/node/115/hl-node", 0x64ec518)
    imported(out/"graph", slot(g, 0x5c9fd74))
    allowed.update(range(0x5c9fd76, 0x5c9fd7a))
    raw = total = exact = 0
    for name, start in BODIES.items():
        va, body = section(g, name)
        assert va == start and ends[start] == start+len(body)
        target = original(t, start, len(body))
        diff = [i for i, b in enumerate(body) if b != target[i]]
        assert all(start+i in allowed for i in diff)
        if name == ".closure":
            for off in (13, 36):
                bad = bytearray(body)
                bad[off] ^= 1
                assert any(start+i not in allowed for i, b in enumerate(bad) if b != target[i])
            print("changed hook branch and call rejected")
        print(name, hex(start), len(body), "linked", body.hex(), "target", target.hex(), diff)
        raw += len(body)-len(diff)
        total += len(body)
        exact += int(not diff)
    assert original(t, 0x5c8114d, 2).hex() == "7507"
    assert original(t, 0x5c81164, 2).hex() == "ffd1"
    assert 0x5c8114d not in allowed and 0x5c81164 not in allowed
    print("raw", raw, total, "exact", exact, len(BODIES), "adjacent slots rejected")
    a = 0x5c9ad9a
    va, body = section(g, ".default")
    want = original(t, a, ends[a]-a)
    assert va == a-16 and len(body) == 360 and len(want) < 360
    print("excluded default", hex(va), len(body), body.hex(), hex(a), len(want), want.hex())


if __name__ == "__main__":
    target, ends = setup()
    print(subprocess.check_output(["readelf", "--version"], text=True).splitlines()[0])
    with tempfile.TemporaryDirectory(dir=c.ROOT/"work") as tmp:
        for i in range(2):
            out = Path(tmp)/str(i)
            out.mkdir()
            build(out)
            graph = link(out, 0x64ec2f8, (HERE/"oom.ld").read_text(encoding="utf-8"))
            print("graph", c.sha(graph))
            if not i:
                first = c.sha(graph)
                check(target, ends, graph, out)
            assert c.sha(graph) == first
