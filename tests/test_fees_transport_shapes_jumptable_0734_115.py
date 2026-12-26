"""Shapes memo must key on holes; jump tables differing past a common prefix differ."""
import importlib.util
from pathlib import Path
import struct
import sys
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-i3913-fees-transport-compiled-instances"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def masked(body, holes):
    out = bytearray(body)
    for lo, hi in holes:
        out[lo:hi] = bytes(hi - lo)
    return bytes(out)


engine = types.SimpleNamespace(masked=masked, sha=lambda b: "")
sys.modules.setdefault("engine", engine)
sys.modules.setdefault("objects", types.SimpleNamespace(EXEC=1, MERGE=0x10, STRINGS=0x20))
sys.modules.setdefault("unwind_compare_115", types.SimpleNamespace())
capture = load("capture_0734", PACKET / "capture.py")
sys.modules["capture"] = types.SimpleNamespace(
    ITEMS=PACKET.parent, ROOT=ROOT, capture=lambda *a: None,
    digest=capture.digest, engine=engine)
sys.modules["judge"] = types.SimpleNamespace(
    BODY="body", DIFFERS="differs", EQUAL="equal", FOLDER="folder",
    NAME="name", PATHLINE="pathline", Walk=object)
instances = load("instances_0734", PACKET / "instances.py")


class ShapesMemo(unittest.TestCase):
    def test_same_digest_other_holes_is_not_the_same_shape(self):
        target = b"\x01\x02\x03\x04\x00\x00\x00\x00"
        image = types.SimpleNamespace(by_size={8: [0x1000]}, read=lambda a, n: target)
        shapes = capture.Shapes(image)
        sha = capture.digest(bytes(8), [(0, 4)])
        self.assertEqual(sha, capture.digest(bytes(8), [(4, 8)]))
        self.assertTrue(shapes.has(8, [(0, 4)], sha))
        self.assertFalse(shapes.has(8, [(4, 8)], sha))


class JumpTablePrefix(unittest.TestCase):
    def test_extra_entry_past_common_prefix_differs(self):
        words = {}
        def table(at, base, offsets):
            for i, off in enumerate(offsets):
                words[at + 4 * i] = struct.pack("<i", base + off - at)
            words[at + 4 * len(offsets)] = struct.pack("<i", base + 500 - at)
        table(0x1000, 0x2000, [0, 4, 8, 12])
        table(0x3000, 0x4000, [0, 4, 8])
        pairs = object.__new__(instances.Pairs)
        pairs.i = types.SimpleNamespace(
            section=lambda va: ".rodata", starts={0x2000: 100, 0x4000: 100},
            read=lambda va, n: words[va][:n])
        pairs.nd = types.SimpleNamespace(show=lambda va: "")
        got = pairs.data(0x1000, 0x3000, 0x2000, 0x4000, [], (16,))
        self.assertEqual(got, [((16,), "jump table", 0x1000, 0x3000)])


if __name__ == "__main__":
    unittest.main()
