import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re11_context_memory_log115  # noqa: E402
import re11_sstore_gas115  # noqa: E402
import re11_storage_account_extcodecopy115  # noqa: E402
import re11_storage_cache_load115  # noqa: E402
import re11_storage_warm115  # noqa: E402

MODS = (re11_context_memory_log115, re11_sstore_gas115, re11_storage_account_extcodecopy115, re11_storage_cache_load115, re11_storage_warm115,)
PUNPCK_MODS = (re11_context_memory_log115,)


class FakeImage:
    relative = {}

    def __init__(self, code):
        self._code = code

    def code(self, va, size):
        return (self._code + bytes(16))[:size]

    def section_of(self, va):
        return (None, None)

    def read(self, va, size):
        return bytes(size)


def run(mod, raw, xmm):
    machine = mod.Machine(FakeImage(raw))
    for index, value in xmm.items():
        machine.xmm[index] = value
    machine.step(0x400000)
    return machine


def words(values):
    return sum(w << (16 * i) for i, w in enumerate(values))


class PshufhwTests(unittest.TestCase):
    """F2 0F 70 is PSHUFHW (shuffle the high words, copy the low
    qword) and F3 0F 70 is PSHUFLW (the mirror image); these copies
    executed F2 0F 70 as the low-word shuffle and rejected F3 0F 70
    (Intel SDM Vol. 2). Where present, 66 0F 6C is PUNPCKHQDQ
    (interleave the high qwords), not the low-qword 66 0F 6D form."""

    def test_pshufhw_pshuflw_pshufd(self):
        src = words([10, 11, 12, 13, 20, 21, 22, 23])
        cases = [
            (bytes.fromhex("f20f70c11b"), words([10, 11, 12, 13, 23, 22, 21, 20])),
            (bytes.fromhex("f30f70c11b"), words([13, 12, 11, 10, 20, 21, 22, 23])),
            (bytes.fromhex("660f70c11b"),
             sum(w << (32 * i) for i, w in enumerate(
                 [23 << 16 | 22, 21 << 16 | 20, 13 << 16 | 12, 11 << 16 | 10]))),
        ]
        for mod in MODS:
            for raw, expected in cases:
                with self.subTest(mod=mod.__name__, raw=raw.hex()):
                    self.assertEqual(run(mod, raw, {1: src}).xmm[0], expected)

    def test_punpckhqdq_punpcklqdq(self):
        a = (0xAAAA << 64) | 0x1111
        b = (0xBBBB << 64) | 0x2222
        cases = [
            (bytes.fromhex("660f6cc1"), (0xBBBB << 64) | 0xAAAA),
            (bytes.fromhex("660f6dc1"), (0x2222 << 64) | 0x1111),
        ]
        for mod in PUNPCK_MODS:
            for raw, expected in cases:
                with self.subTest(mod=mod.__name__, raw=raw.hex()):
                    self.assertEqual(run(mod, raw, {0: a, 1: b}).xmm[0], expected)


if __name__ == "__main__":
    unittest.main()
