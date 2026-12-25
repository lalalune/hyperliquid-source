"""Compare linked unwind records along the request insertion allocation path."""
from hashlib import sha256
import json
from pathlib import Path
from runpy import run_path
from struct import unpack_from
from subprocess import check_output
import sys

import capstone

here = Path(__file__).resolve().parent
a = run_path(str(here.parent / "flat-request-allocator/replay.py"))
u = run_path(str(here.parents[1] / "RE-010-i3917-bridge-entry-unwind/replay.py"))
one, two = [Path(d) / "release/deps/request" for d in sys.argv[1:]]
data = one.read_bytes()
assert data == two.read_bytes()
print("linked pair", sha256(data).hexdigest(), "capstone", capstone.__version__)
probe = u["Image"](data, False)
node = u["Image"](a["data"], True)
symbols = check_output(["nm", "-S", one], text=True).splitlines()
a["slot"](0x64df4c0, 0x1680cab)
a["slot"](0x64df6b8, 0x1680e80)


def locate(name, size):
    line, = [s for s in symbols if s.endswith(" " + name.removeprefix(".text."))]
    addr, length, *_ = line.split()
    assert int(length, 16) == size
    return int(addr, 16)


def dest(image, pc, off):
    return pc + off + 4 + unpack_from("<i", image.read(pc + off, 4))[0]


for name, pc, size in [
    (a["insert"][1].name, 0x454e530, 320),
    (a["a"][43], 0x455f840, 144),
    (a["a"][114], 0x45789c0, 566),
    (a["b"][13], 0x43bc210, 100),
    (a["c"][54], 0x43bd550, 233),
]:
    src = locate(name, size)
    fields = []
    if pc == 0x454e530:
        for off in (43, 114, 167, 289, 302):
            dst = dest(probe, src, off)
            symbol = a["a"][off].removeprefix(".text.")
            if off in (43, 289):
                dst_pc = int(probe.dynamic[dst], 16)
            else:
                dst_pc = dst
            assert any(s.startswith(f"{dst_pc:016x} ") and s.endswith(" " + symbol)
                       for s in symbols)
            fields.append(dict(offset=off, probe_va=dst, target_va=dest(node, pc, off)))
    target = node.extract(pc, size, fields)
    source = probe.extract(src, size, fields)
    print(name, json.dumps([target, source], sort_keys=True))
    assert bool(source["lsda"]) == bool(target["lsda"]) == bool(fields)
    if fields:
        assert target["sites"] == source["sites"] == [
            [38, 255, 295, 0], [298, 8, 314, 1], [306, 14, 0, 0]]
        assert [e["destination"] for e in target["edges"]] == [
            0x64eaea8, 0x45789c0, 0x45789c0, 0x64df6b8, 0x4532890]
    for key in (["frame", "common", "table"] if fields else ["frame", "common"]):
        raw = bytes.fromhex(source[key])
        expected = bytes.fromhex(target[key])
        reference = u["checked"](target, key, expected)
        u["compare"](source, key, raw, reference)
        for i in range(len(raw)):
            bad = raw[:i] + bytes([raw[i] ^ 1]) + raw[i+1:]
            u["reject"](u["compare"], source, key, bad, reference)
        print(hex(pc), key, "raw equal", sum(x == y for x, y in zip(raw, expected)),
              "of", len(expected), "checked equal, rejected flips", len(raw))
