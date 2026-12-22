#!/usr/bin/env python3
"""Unit tests for the RE-001-node115-lu-slotclaim verifier (stdlib only)."""
import hashlib
import os
import struct
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PACKET = os.path.join(ROOT, "research", "work-items", "RE-001-node115-lu-slotclaim")
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 105896032

EXHIBITS = {
    "sc_entry": (0x63ac480, 0x63ac4a1, 12),
    "sc_clear": (0x63ac4a1, 0x63ac4b6, 4),
    "sc_cmp": (0x63ac50f, 0x63ac520, 6),
    "sc_splice": (0x63ac538, 0x63ac557, 8),
    "sc_exit": (0x63ac937, 0x63ac948, 9),
}
CLAIM_E8 = [0x63615b1, 0x636161d, 0x6362347, 0x63649e8, 0x6364d4d,
            0x636a792, 0x636a7a7, 0x636a7bc, 0x636a7d1, 0x636a7e6,
            0x636a7fb, 0x636a81a, 0x636a82c, 0x636a83e, 0x636a850,
            0x636a862, 0x636a874, 0x636a886, 0x636a898, 0x636aa33]


def read_at(data, va, n):
    return data[va - 0x1000: va - 0x1000 + n]


def strict_count(od):
    n = 0
    for l in od.splitlines():
        if l.strip() and l.strip()[0].isdigit() and ":" in l.split()[0]:
            parts = l.split("\t")
            if len(parts) >= 3 and parts[2].strip():
                n += 1
    return n


class TestSlotclaim(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(BIN, "rb") as f:
            cls.data = f.read()

    def test_binary_sha_and_size(self):
        self.assertEqual(len(self.data), SIZE)
        self.assertEqual(hashlib.sha256(self.data).hexdigest(), SHA)

    def test_regenerate(self):
        for name, (s, e, _strict) in EXHIBITS.items():
            with open(os.path.join(PACKET, name + ".hex")) as f:
                claimed = bytes.fromhex("".join(f.read().split()))
            self.assertEqual(claimed, read_at(self.data, s, e - s))

    def test_tamper_control(self):
        for name, (s, e, _strict) in EXHIBITS.items():
            with open(os.path.join(PACKET, name + ".hex")) as f:
                claimed = bytearray(bytes.fromhex("".join(f.read().split())))
            claimed[0] ^= 0xFF
            self.assertNotEqual(bytes(claimed), read_at(self.data, s, e - s))

    def test_strict_counts(self):
        for name, (s, e, strict) in EXHIBITS.items():
            od = subprocess.run(["objdump", "-d",
                                 f"--start-address={hex(s)}",
                                 f"--stop-address={hex(e)}", BIN],
                                capture_output=True, text=True).stdout
            self.assertEqual(strict_count(od), strict, name)

    def test_key_bytes(self):
        self.assertEqual(read_at(self.data, 0x63acb20, 2), bytes.fromhex("31c0"))
        self.assertEqual(read_at(self.data, 0x63ac947, 1), bytes.fromhex("c3"))
        self.assertEqual(read_at(self.data, 0x636a792, 5),
                         bytes.fromhex("e8e91c0400"))

    def test_fde_bounds(self):
        frames = subprocess.run(["objdump", "--dwarf=frames", BIN],
                                capture_output=True, text=True).stdout
        self.assertIn("pc=00000000063ac480..00000000063acb33", frames)

    def test_got_absence(self):
        e_shoff = struct.unpack("<Q", self.data[0x28:0x30])[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack(
            "<HHH", self.data[0x3a:0x40])
        hdrs = []
        for i in range(e_shnum):
            o = e_shoff + i * e_shentsize
            name, _typ, _fl, addr, off, size = struct.unpack(
                "<IIQQQQ", self.data[o:o + 40])
            hdrs.append((name, addr, off, size))
        str_off = hdrs[e_shstrndx][2]
        strtab = self.data[str_off:]
        for (name, _addr, off, size) in hdrs:
            end = strtab.find(b"\x00", name)
            if strtab[name:end].decode() == ".rela.dyn":
                for i in range(size // 24):
                    o = off + i * 24
                    _r_off, _r_info, r_add = struct.unpack(
                        "<QQq", self.data[o:o + 24])
                    self.assertNotEqual(r_add, 0x63ac480)

    def test_census_spot(self):
        for site in (0x636a792, 0x63615b1, 0x636aa33):
            b = read_at(self.data, site, 5)
            self.assertEqual(b[0], 0xe8)
            got = site + 5 + struct.unpack("<i", b[1:5])[0]
            self.assertEqual(got, 0x63ac480)
        self.assertEqual(len(CLAIM_E8), 20)

    def test_manifest_coverage(self):
        man = os.path.join(PACKET, "MANIFEST.sha256")
        with open(man) as f:
            lines = [l.strip() for l in f if l.strip()]
        self.assertEqual(len(lines), 15)
        rc = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"],
                            cwd=PACKET, capture_output=True, text=True)
        self.assertEqual(rc.returncode, 0, rc.stdout + rc.stderr)



import unittest as _ut
import importlib.util as _ilu
from pathlib import Path as _Path
_spec = _ilu.spec_from_file_location("node115_lu_slotclaim", _Path(__file__).resolve().parents[1] / "tools" / "node115_lu_slotclaim.py")
TOOL_MOD = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(TOOL_MOD)


class FailExactTests(_ut.TestCase):
    def test_fail_exact_str_message(self):
        for message in (123, None, b"x", ["x"]):
            with self.assertRaisesRegex(ValueError, "exact str message"):
                TOOL_MOD.fail(message)
        with self.assertRaises(SystemExit):
            TOOL_MOD.fail("checked fact")

class ReadAtExactTests(_ut.TestCase):
    def test_read_at_exact_bytes_and_bounds(self):
        data = bytes(range(256)) * 32
        self.assertEqual(TOOL_MOD.read_at(data, 0x1000, 4), data[:4])
        self.assertEqual(TOOL_MOD.read_at(data, 0x1000 + len(data), 0), b"")
        for bad in (bytearray(data), memoryview(data), "A" * len(data),
                    list(data)):
            with self.assertRaisesRegex(TypeError, "exact bytes"):
                TOOL_MOD.read_at(bad, 0x1000, 4)
        for va, n in ((0x1000, len(data) + 1),
                      (0x1000 + len(data), 1),
                      (0x1000 + len(data) + 1, 0)):
            with self.assertRaisesRegex(ValueError, "past end"):
                TOOL_MOD.read_at(data, va, n)


if __name__ == "__main__":
    unittest.main()
