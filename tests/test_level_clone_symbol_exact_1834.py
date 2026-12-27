"""Regression: wrong record symbol / field addend must be refused by check()."""
import hashlib
import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-i3915-level-clone-family"
spec = importlib.util.spec_from_file_location("level_clone_1834", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

STARTS = [v.CLONE] + [d for _, _, d, _ in v.EDGES]
NAMES = {v.CLONE: "copy_level", 0x522A880: "clone_subtree", 0x584E7A0: "VecDeque",
         0x58563D0: "VecDeque", 0x51B20B0: "drop_in_place", 0x51DA3A0: "dying_next"}


def fixture():
    binary, native, records = bytearray(), {}, []
    for va in STARTS:
        body, target = bytearray(400), bytearray(400)
        fields = [[at, 4, -4] for parent, at, _, _ in v.EDGES if parent == va]
        for parent, at, dest, _ in v.EDGES:
            if parent == va:
                target[at - 1] = 0xE8
                struct.pack_into("<i", target, at, dest - (va + at + 4))
                body[at - 1] = 0xE8
        native[va] = bytes(target)
        records.append(dict(start=va, end=va + 400, offset=len(binary),
                            source_sha256=hashlib.sha256(bytes(body)).hexdigest(),
                            symbol=NAMES[va], fields=fields, unwind=f"u{va}"))
        binary.extend(body)
    return bytes(binary), native, records


class Target:
    def __init__(self, native):
        self.native = native
        self.fdes = {va: {"end": va + 400} for va in STARTS}

    def body(self, va, length):
        return self.native[va][:length]

    def frame(self, va):
        return va


def same_code(a, fields, b):
    masked = {p + i for p, _ in fields for i in range(4)}
    return len(a) == len(b) and all(x == y for i, (x, y) in enumerate(zip(a, b))
                                     if i not in masked)


class SymbolExact(unittest.TestCase):
    def run_check(self, records):
        binary, native, _ = fixture()
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "bodies.bin").write_bytes(binary[:400])
            with patch.object(v, "PRIOR", Path(d)), \
                    patch.object(v, "frame_digest", lambda va: f"u{va}"), \
                    patch.object(v.uc, "same_code", same_code):
                v.check(Target(native), binary, records)

    def test_wrong_symbol_refused(self):
        _, _, records = fixture()
        records[1] = dict(records[1], symbol="unrelated_function")
        with self.assertRaisesRegex(ValueError, "symbol"):
            self.run_check(records)

    def test_wrong_addend_refused(self):
        _, _, records = fixture()
        records[0] = dict(records[0], fields=records[0]["fields"] + [[10, 9, 0]])
        records[0]["fields"].sort()
        with self.assertRaisesRegex(ValueError, "field"):
            self.run_check(records)


if __name__ == "__main__":
    unittest.main()
