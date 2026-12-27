#!/usr/bin/env python3
"""Regression tests for signed disp8/disp32 field decoding."""
import importlib.util
import os
import struct
import sys
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# parse_fields needs none of the ELF helpers; stub the imports.
for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.ModuleType(_name))
sys.modules["elf_index"].sections = lambda *a: None
sys.modules["elf_index"].unwind_index = lambda *a: None
sys.modules["fde_extents"].eh_frame_records = lambda *a: None
sys.modules["fde_extents"].uleb = lambda *a: None
_spec = importlib.util.spec_from_file_location(
    "abci_tree_cursor115",
    os.path.join(ROOT, "tools", "abci_tree_cursor115.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


def body(parent):
    """Pinned-shape body whose node offsets hang off `parent`."""
    raw = bytearray(0x2B4)

    def put(off, hexs):
        data = bytes.fromhex(hexs)
        raw[off:off + len(data)] = data

    def put32(off, value):
        raw[off:off + 4] = struct.pack("<i", value)

    put(1, "488b47"); raw[4] = 0x40
    put(0x11, "837f"); raw[0x13] = 0x20; raw[0x14] = 1
    put(0x1B, "488b57"); raw[0x1E] = 0x28
    put(0x1F, "488b47"); raw[0x22] = 0x38
    put(0x41, "488b57"); raw[0x44] = 0x30
    put(0x60, "440fb782"); put32(0x64, parent + 2)   # node_len
    put(0x68, "4a8b94c2"); put32(0x6C, parent + 8)   # child_base
    put(0x14F, "0fb782"); put32(0x152, parent)       # parent_index
    put(0x171, "4c8b8cc1"); put32(0x175, parent)     # sibling_base
    put(0x26E, "4883c2"); raw[0x271] = 0x60
    put(0x262, "488d04"); raw[0x265] = 0xC1
    put(0x266, "488d14"); raw[0x269] = 0xD2
    put(0x26A, "488d14d1")
    return bytes(raw)


class SignedDisplacementTest(unittest.TestCase):
    def test_negative_disp32_offsets_decode_signed(self):
        fields = mod.parse_fields(body(-152))
        self.assertEqual(fields["parent_index_offset"], -152)
        self.assertEqual(fields["node_len_offset"], -150)
        self.assertEqual(fields["child_base_offset"], -144)
        self.assertEqual(fields["sibling_base_offset"], -152)

    def test_positive_offsets_unchanged(self):
        fields = mod.parse_fields(body(0x168))
        self.assertEqual(fields["parent_index_offset"], 0x168)
        self.assertEqual(fields["node_len_offset"], 0x16A)
        self.assertEqual(fields["child_base_offset"], 0x170)
        self.assertEqual(fields["sibling_base_offset"], 0x168)


if __name__ == "__main__":
    unittest.main()
