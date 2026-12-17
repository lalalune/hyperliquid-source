"""RE-005 #3929. Check the two native address-vector paths behind index 127."""
import hashlib
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import elf_index
import fde_extents

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# ELF VAs, compared length, and offsets of the signed 32-bit operands.
# Only the wrapper prefixes through the vector call are in scope.
PAIRS = (
    (0x2dd2980, 0x4de6210, 31, (0x11, 0x1b)),
    (0x232cd90, 0x58251a0, 578, (0x1d, 0xb2, 0x159, 0x1e4, 0x1fd, 0x203, 0x213, 0x236, 0x23e)),
    (0x26e5710, 0x5aaa460, 456, (0x16, 0x34, 0x40, 0x130)),
    (0x2cd79c0, 0x5821150, 243, (0x5c, 0xa2, 0xba, 0xd2, 0xea)),
    (0x2cd7ac0, 0x5821250, 229, (0x59, 0xac, 0xc4, 0xdc)),
    (0x2cd7bb0, 0x5821340, 229, (0x59, 0xac, 0xc4, 0xdc)),
)


def compare(a, b, left, right, offsets):
    """Retain each raw operand and destination. Compare all intervening bytes."""
    records = []
    pos = 0
    for off in offsets:
        if left[pos:off] != right[pos:off]:
            raise ValueError("different instruction bytes")
        row = []
        for start, body in ((a, left), (b, right)):
            dest = start + off + 4 + struct.unpack_from("<i", body, off)[0]
            row.extend((hex(start + off), body[off:off + 4].hex(), hex(dest)))
        records.append("\t".join(row))
        pos = off + 4
    if left[pos:] != right[pos:]:
        raise ValueError("different instruction bytes")
    return records


class PeersBudget(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        if hashlib.sha256(cls.image).hexdigest() != DIGEST:
            raise ValueError("wrong node #115 image")
        sections = elf_index.sections(cls.image)
        cls.sections = {s["name"]: s for s in sections}
        _, frames = fde_extents.eh_frame_records(cls.image, sections)
        cls.bounds = {(f["start"], f["end"]) for f in frames}

    def read(self, section, va, length):
        s = self.sections[section]
        delta = va - s["address"]
        self.assertGreaterEqual(delta, 0)
        self.assertLessEqual(delta + length, s["size"])
        pos = s["offset"] + delta
        return self.image[pos:pos + length]

    def test_paired_calls_and_displacements(self):
        path = ROOT / "research/work-items/RE-001-node115-odd-module-replay/peers-budget"
        expected = (path / "operands.tsv").read_text().splitlines()[1:]
        actual = []
        for a, b, size, offsets in PAIRS:
            for start in (a, b):
                self.assertIn((start, start + (599 if size == 31 else size)), self.bounds)
            left, right = (self.read(".text", base, size) for base in (a, b))
            actual.extend(compare(a, b, left, right, offsets))
        self.assertEqual(actual, expected)

    def test_reader_dispatch(self):
        for addr in (0x5f430e, 0x93a9f1):
            self.assertEqual(self.read(".rodata", addr, 6), b"NodeIp")
        # Markers 251..254, relative to each reader entry after table dispatch.
        for i, (a, b, _, _) in enumerate(PAIRS[3:]):
            expected = (0x69, 0x75, 0xc3, 0xab) if i == 0 else (0x66, 0x7e, 0x72, 0xb5)
            for table, entry in ((0x60be7c + 16 * i, a), (0x935bcc + 16 * i, b)):
                words = struct.unpack("<4i", self.read(".rodata", table, 16))
                self.assertEqual(tuple(table + w - entry for w in words), expected)
        # Distinct error slots must resolve to the same constructor.
        slots = {0x64e6c40: 0x5822700, 0x64e7f78: 0x5822700, 0x64e7f88: 0x5822700,
                 0x64e6c38: 0x58225c0, 0x64e7f70: 0x5822490, 0x64e7f80: 0x5822710}
        rela = self.sections[".rela.dyn"]
        data = self.read(".rela.dyn", rela["address"], rela["size"])
        actual = [(s, info, target) for s, info, target in struct.iter_unpack("<QQq", data)
                  if s in slots]
        self.assertCountEqual(actual, [(s, 8, t) for s, t in slots.items()])

    def test_precharge_stride_corruption(self):
        a, b, size, offsets = PAIRS[1]
        left = bytearray(self.read(".text", a, size))
        right = self.read(".text", b, size)
        self.assertEqual(left[0x36], 24)
        left[0x36] = 23
        with self.assertRaisesRegex(ValueError, "instruction bytes"):
            compare(a, b, left, right, offsets)
