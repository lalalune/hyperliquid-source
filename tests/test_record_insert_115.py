#!/usr/bin/env python3
"""Regression tests for tools/record_insert_115.py qword width and slice lengths."""
import importlib.util
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
_spec = importlib.util.spec_from_file_location(
    "record_insert_115", os.path.join(ROOT, "tools", "record_insert_115.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)



class QwordWidth(unittest.TestCase):
    def test_resolve_wide_qword_in_wraps(self):
        seen = []
        def hash64(data, length, seed):
            seen.append(data)
            return 0
        out = mod.resolve_value(None, (b"a", 1), (b"b", 1), 0,
                                (1 << 64) + 5, 8, hash64)
        self.assertEqual(out, bytes(8))
        self.assertIn((5).to_bytes(8, "little"), seen)

    def test_min_install_wide_keypart_wraps(self):
        wide = (1 << 64) + 5
        self.assertEqual(
            mod._cas_min_install(0, mod.C20_SENTINEL, wide), 5)
        self.assertEqual(
            mod.first_install(0, mod.C20_SENTINEL, wide), (5, 5))

    def test_validate_wide_protection_wraps(self):
        buf = (mod.encode_varint32(10) + b"ab" + bytes(8)
               + mod.encode_varint32(1) + b"v")
        ok, msg = mod.validate_key(buf, 0, 1 << 64,
                                   lambda d, l, s: 0)
        self.assertTrue(ok, msg)


class SliceLengths(unittest.TestCase):
    def test_key_built_from_slice_lengths_not_buffers(self):
        owner = mod.fresh_owner(width=8)
        captured = {}
        product = {
            "slot0": None,
            "inner_slot2": lambda size: bytearray(size),
            "slots": {0x10: "canonical",
                      0x08: lambda kb: captured.setdefault("kb", kb)},
        }
        owner["products"][0xA50] = product
        out = bytearray(16)
        status, msg, events = mod.record_insert(
            owner, out, (b"abcdef", 3), (b"xyz!", 2), 5, 0,
            direct=0x1122334455667788)
        self.assertEqual(status, "ok")
        expected = bytearray(mod.build_key(b"abc", b"xy", 5, 0, 8))
        expected[-8:] = (0x1122334455667788).to_bytes(8, "little")
        self.assertEqual(captured["kb"], bytes(expected))
        self.assertEqual(owner["a68"], mod.key_total(b"abc", b"xy", 8))


if __name__ == "__main__":
    unittest.main()
